# Peer relay

## Disco and Geneve codecs

The disco codec parses and marshals relay types `0x04` through `0x09`.
`DISCO_MAX_ENDPOINTS` is 64. Parse and marshal return `DISCO_ERR_LIMIT` for
larger relay endpoint lists. Version-zero relay lists need at least one
endpoint when parsed. Each endpoint is 16 address bytes and a two-byte port.
`DISCO_KEY_SIZE` and `DISCO_RELAY_CHALLENGE_SIZE` are 32 bytes, and
`DISCO_RELAY_CLIENTS` is two keys. The shared `DISCO_TXID_SIZE` is 12 bytes
for Ping and Pong. Lifetimes keep the signed nanosecond bits on the wire.
The existing `DISCO_MAX_PACKET` limit is 65,507 bytes for encrypted framing.

The Geneve codec uses `GENEVE_FIXED_HEADER_SIZE` of 8 bytes. Decode rejects
short buffers and ignores option length, reserved bits, and trailing bytes.
Encode requires a set VNI, takes its low 24 bits (`GENEVE_VNI_MAX` is
`0xffffff`), and rejects versions above `GENEVE_MAX_VERSION` (3).
The relay server and magicsock's relay client are their callers.

## Server

`src/relay/` runs the server the way `feature/relayserver` and `net/udprelay` do.
`tailscale set --relay-server-port=N` starts it on UDP port N for IPv4 (required) and
IPv6 (optional), with a new disco key, VNIs from 1 and Lamport IDs from 1. An empty
port stops it, and a new port, the `disable-relay-server` node attribute or its removal
restarts it. So does another node (`profileStateChanged` without `sameNode`): a profile
switch, logout, or a login that lands on another saved profile closes the sockets and
reopens them with a new disco key, new MAC secrets and an empty table, and forgets the
old node's `disable-relay-server`. Static endpoints apply in place. While the port is set, Hostinfo carries
`"PeerRelay":true`, whether or not the server could bind. A server that should run but
failed to bind retries on the next reconfiguration or allocation request, as the reference does.

magicsock answers an `AllocateUDPRelayEndpointRequest` only over DERP, from the netmap
peer whose disco key sent it, when the request names that key, and when the packet
filter grants that peer `tailscale.com/cap/relay` toward us. The response goes back over
the peer's home DERP. A refused allocation (zero key, no candidates yet, the server's own
key) is logged and gets no response, as the reference refuses. Binds,
challenges (keyed BLAKE2s over VNI, generation, invited key and source, with two-minute
secret rotation and the previous secret still accepted), forwarding, the 30 s bind
lifetime, the 5 min steady-state lifetime and the 30 s GC period follow `server.go`.
Packets from an unbound source, for an unknown VNI, or from either client before both
are bound are dropped silently. `debug-peer-relay-sessions` writes `status.ServerStatus`
as `json.Marshal` with the sniffed `text/plain; charset=utf-8` type, needs no
permission and answers other methods 405 `GET required`.

The server publishes endpoint gauges (`connecting` and `open`) and counts forwarded
datagrams and bytes by input and output address family. Client metrics expose the same
counts, plus the cumulative Linux receive-queue overflow counter when the socket supports
it. Closing the server zeros the client gauges and forwarding aggregates. The most recent
user-metric snapshot remains registered until restart. `peer-relay-diagnostics` compares
the registries before startup, at startup, after stop and after restart. `peer-relay`
checks their values after forwarding real traffic.

Bounds and deliberate differences:

- At most 64 sessions (`RELAY_SESSIONS`, 280 bytes each). A session counts for the node
  that requested it, by the node key DERP authenticated. At the bound an allocation first
  forgets expired sessions, then evicts a session of the node holding the most, or one of
  its own when the requester holds at least as many as every other node: unbound before
  bound, older before newer. A request is never refused. A node loses a session to
  another only while it holds more than that node and no fewer than any, so a node
  holding fewer sessions than the largest holder keeps all of them, and a node holding
  one loses it only when 64 distinct nodes hold one each. An evicted pair allocates again
  on its next attempt, as after an expiry. The reference's map only ends at its 2^24
  VNIs, so there one node's requests never displace another's.
- A response carries at most 16 candidates (`RELAY_ADDRS`), statics first, to bound the
  server's memory; the reference lists every candidate, and clients, ours included, take 64.
- The relay accepts UDP datagrams up to 8,980 bytes, enough for the largest
  automatic MTU probe over IPv4 with Geneve. The reference relays up to 64 KiB.
- One socket per family with 1 MiB buffers. The reference opens up to GOMAXPROCS sockets
  per family with SO_REUSEPORT and 7 MiB buffers, and closes the server on a read error.
- Candidate discovery every 20 to 26 s: local addresses on the bound ports, then one STUN
  request per DERP region (at most 64) and family from the server's sockets, answered
  within 3 s. The first mapping per family is kept, others only when seen twice, and
  `ip:boundport` is added when IPv4 mappings vary. The reference runs netcheck's OnlySTUN
  report and also asks cloud metadata services, which we skip.
- While the daemon is stopped, discovery has no DERP map and offers local and static
  candidates only; the reference keeps the last DERP map.
- Another node means a change of `Persist.NodeID`, except from empty; the reference
  decides by profile. A login that replaces the current profile's node (a re-auth as an
  account with no saved profile) restarts ours and keeps the reference's server. A new
  profile's first login that lands on another saved profile restarts the reference's,
  whose table is still empty, and keeps ours.
- Omitted with `relayserver`: no server, route, command or Hostinfo field; allocation
  requests are dropped silently; the prefs and `set` flags still store, as in the reference.

Proof: `unit_relay` covers allocation and reuse, both binds, wrong challenges, sources,
generations and VNIs, MAC rotation, forwarding and its counters, the lifetimes, and
fairness at the bound: one node filling the table while an honest pair is served, two
heavy nodes and a light one, the heaviest requester, unbound before bound, and an
evicted endpoint dropping packets. It also reconfigures the whole server: the same node
keeps its sessions, another node gets new keys and an empty table that drops the old
session's packets and loses the old `disable-relay-server`. Scenario `peer-relay` blackholes node1 and node2 from each other and runs
node0 as the server with reference clients: debug output, LocalAPI JSON and methods,
Hostinfo at control, node1's ping path and status, and kernel pings, with the server on,
off, on again and moved to another port, then node0 switching to a second profile (a
second node with the same port), whose server must have no sessions. Its variants are node0
ours and both CLI/daemon cross pairings; the [client](#client) adds every mix with our clients.
`check-omit-relayserver` compares it and
`cli-docs` against the reference built with `ts_omit_relayserver`.

## Client

`debug peer-relay-servers` prints the current candidates as a sorted JSON array of
tailnet IPs, including self when a grant permits it. The LocalAPI debug action returns
the same list as compact JSON with a trailing newline and `text/plain; charset=utf-8`.
Both read the live relay client set and its existing 16-server bound. Omitting the
relay server still permits clients and their diagnostic command. `peer-relay-diagnostics`
compares both interfaces against the reference.

magicsock reaches a peer through a third node's relay server the way `relaymanager.go` and
the relay parts of `endpoint.go` and `magicsock.go` do (`src/magic/magic_relay.c`,
`magic_relay_bind.c`). The candidate servers are the netmap nodes, self included, whose
capability version is at least 121 (self is exempt), that are not `UnsignedPeerAPIOnly`, and
that the packet filter lets grant `tailscale.com/cap/relay-target` toward us. The
`disable-relay-client` and `only-tcp-443` node attributes empty that set and make us ignore
CallMeMaybeVia, which is logged. Peers below capability version 121 never get relay paths.

Discovery runs on WireGuard sends, heartbeats, `tailscale ping` and received CallMeMaybe, never
over a trusted direct path, at most every 30 s, and while a relay path is trusted only once a
minute. It sends one AllocateUDPRelayEndpointRequest per server over the server's home DERP,
or calls our own server directly, retries once after 3 s and gives up after 10 s. A response
with the waiting generation and disco pair starts a handshake and goes to the peer as a
CallMeMaybeVia; a CallMeMaybeVia from the peer starts one too. Endpoints are deduplicated by
server disco key and VNI, then by peer and server, the higher Lamport ID winning, and one equal
to the trusted best path is not rebound. The handshake sends a Bind to every address, answers
the first BindChallenge with an Answer and a disco ping, pings again when the peer's ping
arrives (at most 10 pings), and ends at the first matching pong or at the bind lifetime, at most
30 s. Every relayed ping gets a relayed pong.

A proven relay path becomes the best path when the current one is untrusted, is on the same
relay server, or loses to it in betterAddr, where any direct path beats any relay path. It is
trusted for 6.5 s after each pong, with a wire MTU of 1360 (SafeWireMTU); Geneve's 8 bytes count
in ping MTU checks. Heartbeats ping it; when a ping times out after trust lapsed, sends fall
back to DERP until discovery finds a relay again. Direct pings continue while a relay path is
in use, so a direct path that appears later replaces it. `tailscale ping` pings a trusted relay
path and every direct candidate, and reports `PeerRelay` as `ip:port:vni:N`. Status fills
`CurAddr` (direct) or `PeerRelay` from the trusted path after a send; a CLI ping counts as a
send and starts the heartbeat, as in the reference, so `Active` and `CurAddr` follow pings too.

Packets on the shared UDP sockets are classified as `packetLooksLike` does: a Geneve header
(version and reserved bits zero) with the disco protocol around a disco packet is relayed
disco, with the WireGuard protocol relayed WireGuard, anything else naked. Relayed WireGuard
is stripped in place in the receive buffer; sends put the 8-byte header in its own iovec, so
nothing is copied or allocated. Packets go to the `peer_relay_ipv4/6` metric paths.

Bounds and deliberate differences:

- The client allocates through at most 16 candidate servers (`RELAY_SERVERS`, 66 bytes each).
  Diagnostics list every eligible netmap peer and self. The client logs and skips later
  candidates. At most 16 allocations in flight (`RELAY_ALLOCS`, 56 bytes); a peer's discovery skips
  servers past it until its next round. At most 8 handshakes in flight (`RELAY_HANDSHAKES`, 368
  bytes), each counted for the peer it is for, whether our allocation or that peer's
  CallMeMaybeVia started it. At the bound a new handshake ends the oldest of the peer holding
  the most, or of its own peer when no peer holds more, and is logged; it is never refused.
  A peer loses a handshake to another only while it holds more than that peer and no fewer
  than any, so a peer holding fewer than the largest holder keeps all of them, and one peer's
  CallMeMaybeVia messages end a handshake we started for another peer only when that peer
  holds the most. The reference's maps are unbounded. The client's tables are 6,464 bytes and
  each path gains 104 bytes (3,328 for 32 paths).
- A handshake in flight for a peer skips our discovery round for that peer, as the reference
  skips while any work for it is in flight, but never two rounds in a row. In the reference a
  peer that keeps renewing CallMeMaybeVia endpoints keeps our discovery for its path off.
- A relay endpoint with VNI 0 is refused, and so is a relayed packet with VNI 0: servers,
  the reference's and ours, allocate from 1 (`minVNI`), and 0 means direct here. The
  reference client accepts VNI 0 from a server that hands one out.
- Disco messages other than large pings are sealed into one 1,360-byte buffer
  (`DISCO_MAX_SEALED`), which holds every message the parser accepts: an allocation response
  with 64 endpoints, so CallMeMaybeVia forwards every address a server lists. A message that
  still fails to seal is dropped and logged once per message type.
- Reading a CallMeMaybeVia or an allocation response drops endpoint addresses that cannot
  be a relay server's UDP address: the DERP magic address 127.3.3.40 on any port, the
  unspecified addresses 0.0.0.0 and ::, and port 0. An endpoint with none left is logged and
  ignored. The reference binds to every address `IsValid` accepts; its Bind to 127.3.3.40:N
  goes to DERP region N, dialing it if needed, addressed to the zero node key, and the DERP
  server drops it.
- A send to the DERP magic address with no node key (only a peer-supplied address can make
  one) is dropped before any region lookup or dial.
- The trusted-best check before a handshake reads the path when the endpoint arrives, not the
  snapshot taken when discovery started.
- Allocating on our own server is a direct call, not an event bus round trip.

Proof: `unit_magic_relay` drives the state machine with the disco transmit side replaced:
allocation on two servers with one silent (retry, timeout), a stale generation, the
CallMeMaybeVia and binds, duplicate and newer Lamport IDs, the challenge, a second challenge,
relayed ping and pong, path selection against trusted and untrusted direct paths, the bind
lifetime, the handshake, server and allocation bounds, stopping and the
`disable-relay-client` attribute; `unit_magic_relay_bounds` feeds a CallMeMaybeVia and an
allocation response naming the DERP address of region 1 and of no region, unspecified
addresses and port 0, fills the handshake table from one peer while our allocation for
another still gets a handshake, then has the filling peer, now the largest holder, end only
its own, and renews a peer's handshake across two discovery rounds. `unit_magic_disco_tx`
sends to both DERP addresses with no node key and seals CallMeMaybeVia messages with 18 and
64 endpoints that the peer opens whole. `magiccheck` has a Go peer send such a
CallMeMaybeVia over a real DERP server, and a disco ping over UDP from 127.3.3.40:1 so the
pong would go to the connected region 1 with no key; the C node must keep answering pings.
Scenario `peer-relay` runs every ours/reference mix of server and clients: both clients'
ping paths and status, kernel pings and a TCP echo through the relay, fallback to DERP with the server off, recovery on and on a moved port, then the direct
block lifts and both move to a direct path. Bulk throughput through the relay and then direct
goes to `relay-bulk.txt`.
