# Network map cache

Each profile stores its network map as hex-named JSON records under
`<varroot>/profile-data/<profileID>/netmap-cache/`. With `TS_USE_CACHED_NETMAP` on by default,
startup reads a cache with a self node before contacting control. Replay streams the records
through the map decoder, which publishes peers in numeric ID order.

A full map with the `cache-network-maps` node attribute updates changed records and prunes stale
keys. A full map without the attribute, or with the knob off, clears the cache. Peer deltas
update or remove the affected peer records. A home relay change can update the self node and
tailnet settings independently of the attribute and knob.

The `netmap-cache` and `netmap-cache-1k` scenarios restart a node with control unreachable
and DERP available. The small scenario also changes daemon implementations across a restart.
Logout removes the old profile's files in Subscale. Tailscale retains them.
`OMIT=cachenetmap` removes the cache feature.

# Map compression

A single-segment zstd frame containing more than 256 KiB of map JSON exceeds Subscale's
window limit. The control server sees the map request retried without compression because
decoding a zstd frame requires the full window in RAM.

# Map response deltas

- Known difference: if one map response sets a peer's Online in both `OnlineChange` and
  `PeersChangedPatch`, the reference publishes the OnlineChange value until the next full map
  and we publish the patch's. tailcfg.go says control sends PeersChangedPatch on its own.

# Peer limit

The reference has no peer limit. Ours holds at most `NETMAP_MAX_PEERS` peers, 1024 by
default and set with `make MAX_PEERS=n`, and a netmap block of 1310 bytes per peer split into
two banks; a map must fit one bank. Every peer-indexed table derives its size from
`NETMAP_MAX_PEERS`: WireGuard slots, outbound and OS routes (ten per peer plus 96), the DNS
configuration (320 bytes per peer plus 32 KiB), debug history, the address index, tailnet
lock's tables and the CLI's status. So a map that commits never loses a peer to a full table.

A map over either bound is a deliberate difference. We keep the last map that fit, so
`tailscale status` shows the old peers, and status, `status --json` and LocalAPI health
report `Tailscale could not apply the latest network map: this client's limit on <bound> was
exceeded`, with `<bound>` `peers (1024)` or `network map memory (655 KiB)`. The log names the
same bound. Control retries at its longest backoff (15 to 45 seconds) instead of ramping up
from 10 ms, and the warning clears when a map commits. We never apply part of a map. The rejected map does not latch the
packet filter or SSH policy closed: the last map's policies stay in force, as they would
while control is unreachable.

An update that does not fit beside the current map in the staging bank (a delta changing
most peers on a map that fills more than half a bank) is not a limit: it gets the usual
backoff and a fresh session, whose full map needs only its own space. A full `Peers` list on
a live session stages only the new peers, so a test control server that sends every update
as a full map does not force a reconnect per update.

`peers-1k` (opt-in, run by name) registers 1000 synthetic peers beside two real nodes. Both
implementations reach Running with every peer and match on `status`, `status --json` and a
ping. It then adds peers to one more than our limit: ours keeps 1001 peers, warns and polls
at most once in 12 seconds, while the reference takes the map; when the extra peers are
removed, both converge on the same state. At 1000 peers our daemon's peak anonymous RSS is
about 2.8 MiB. Endpoint history keeps 68 bytes per peer (node and disco key) and gives a
peer its 332-byte record only at its first event; `debug-core` covers a peer with no events
and a disco key change before any other event.
`unit_netmap_limit` covers the bounds, the kept map, the untouched latches and the
live-update case.

## Active peers

The reference has no limit on peers exchanging traffic at once. Ours holds a WireGuard
session and a magicsock path for at most `WG_MAX_SESSIONS` peers. The default is the smaller
of 256 and `NETMAP_MAX_PEERS`. `make ACTIVE_PEERS=n` sets it explicitly, up to `NETMAP_MAX_PEERS`.
Within the limit nothing differs. Past it, a peer that needs a
session takes the one of the least recently active peer, unless that peer was active within
the last 15 seconds (`WG_SESSION_BUSY`, the time a WireGuard peer whose data went unanswered
waits before it rekeys); then the new peer's packet or handshake initiation is dropped, and
its handshake retries bring it in once a session goes idle. Paths follow the same rule. A
peer whose session was evicted loses what it sends with its old keys until it or we start a
new handshake. Status still reports an evicted peer as the reference's lazy WireGuard peer:
`InEngine`, `RxBytes`, `TxBytes` and `LastHandshake` stay until 9 minutes after its last
handshake (`3 * RejectAfterTime`). One evicted before any handshake completed drops them at
once, where the reference keeps them 9 minutes from the peer's first use. The daemon logs `wg: more peers active than 256 sessions: ...` with counts of
evictions, refusals and packets for unknown sessions, and `magicsock: more peers active
than 256 paths`, each at most once a minute. `unit_wg_fleet` measures this with 40 and 300
real WireGuard peers; `unit_wg_session` and `unit_magic_paths` cover the rules.

Memory is the practical bound: each active peer adds about 2.7 KB of anonymous memory. With
300 known peers, 256 active peers measured 2,540 kB peak `RssAnon` in `tun-bulk`
(`TUN_BULK_EXTRA_PEERS=300 TUN_BULK_ACTIVE_PEERS=255`). With 1,000 known peers the 3 MiB
gate allows about 55 active peers.

## Candidate endpoints per peer

The reference keeps every candidate endpoint of a peer. Ours keeps at most eight per active
peer (`PATH_EPS`, 64 bytes each): the netmap's `Endpoints`, CallMeMaybe addresses and
sources the peer pinged us from. At the cap a newcomer takes the slot of the weakest
candidate other than the best path, and only when it ranks above it: a ping received more
recently ranks higher, then an earlier place in the netmap's `Endpoints`, with addresses not
in the netmap last. So the first eight netmap endpoints stay, which puts the port-mapped and
STUN addresses (`determineEndpoints` lists them first) ahead of local ones, and an address
the peer pinged us from displaces the last of them. A CallMeMaybe address absent from the
netmap can replace the weakest netmap address that has sent neither a ping nor a pong, with
index 0 protected. `unit_magic_endpoint` covers the rule.

## DERP region connections

The reference opens a DERP connection to every region it needs. Ours keeps four slots by
default for the home region and the regions of peers we send to. At the limit, a new region closes
the connection of the least recently written region other than home (`magicsock: closing
derp-N for derp-M`), which drops the peer routes learned on it, and dials the new one. As
for any region still connecting, the packet that needed it waits only if it is a WireGuard
handshake message (the latest one, at most 148 bytes); anything else is dropped. When the
connection to close still has a DNS lookup in flight, nothing is dialed and the packet is
dropped.
`make DERP_REGIONS=n` sets the limit (minimum 1). Each extra slot reserves 25,064 bytes of
static storage on aarch64, untouched until dialed, and adds about 60 KiB of memory while its TLS connection is up.

## Netcheck rounds

Both run a full round first and every five minutes (`fullReportInterval`), and incremental
rounds between them, with the reference's probe plan (`magic_netcheck_plan.c`, after
`makeProbePlan`): a full round sends three tries per region and family 100 ms apart, rotating
through the region's nodes; an incremental one probes the last report's three fastest regions
and home, with two tries for the fastest two and four for home, spaced by 120% of the last
latency. A reply to any try ends that region and family. Nodes listed by HostName alone are
resolved through the bounded resolver. The plan holds at most 192 probes (32 regions in a full
round). The address families are the bound UDP sockets, not the interfaces' addresses, and a
region and family none of whose tries could be sent ends at once instead of waiting out the
round. The home choice reads the current round plus the previous home's hysteresis, so it can
move on one round's latencies where the reference would wait for a better five-minute minimum.
Exit-node suggestions use a five-minute latency history (`magic_netcheck_history.c`). `tailscale netcheck` waits for every region up to 3 s; the
reference's CLI without `--verbose` stops twice the slowest of the first three regions later,
as our daemon does.

`metrics-netcheck` and `netcheck-plan` compare verbose stderr for healthy STUN,
hostname-only nodes, retrying a second node, failed binds, disabled STUN, captive
portal status, HTTPS rejection and ICMP fallback. The transcripts keep duplicate
probe lines and normalize measured durations, allocated ports and the order of
concurrent log lines.

The standalone client uses the bounded HTTP and DNS clients. HTTP transport
failures can have shorter error text than Go's nested errors. HTTPS measures the
first node with a successful TCP connection in each region. Portal detection
starts 200 ms into a full round and tries up to five endpoints concurrently per
interface, visiting at most sixteen interfaces.

## WireGuard handshake load

wireguard-go answers handshake messages with cookie replies, and limits those carrying a valid
MAC2 to 20 per second per source IP, while its handshake queue holds at least 128 messages
(`QueueHandshakeSize` / 8) and for one second after (`IsUnderLoad`). We handle handshakes as they
arrive, with no queue, so we count them: the 128th message with a valid MAC1 within one second
(`WG_UNDER_LOAD_HANDSHAKES`) starts the same state, which ends one second after the last message
counted at or past it. Ours therefore also trips on 128 or more per second that the reference
would drain without queueing, and messages with a bad MAC1 count in the reference's queue but
not here. `unit_wg_cookie` covers it.

## WireGuard staged packets

While a peer has no usable sending key, wireguard-go stages up to 128 batches of packets for it
(`QueueStagedSize` = `conn.IdealBatchSize`, `StagePackets` drops the oldest batch), so at least
128 packets. Ours stages at most 8 packets per peer (`WG_STAGED_PER_PEER`) and 16 across all
peers (`WG_STAGED_PACKETS`), dropping the oldest packet of the peer with the longest queue. A
burst of more than 8 packets to one peer during a handshake's round trip (a browser's parallel
TCP SYNs through a subnet router, say) loses the oldest, which TCP resends after its 1 s SYN
timeout. The pool is 16 slots of 1,316 bytes, 21 KiB of BSS touched only when used.

## WireGuard replay window

wireguard-go's replay filter accepts a counter up to 8,128 behind the highest seen
(`replay.Filter`, 128 blocks of 64 bits less one). Ours accepts up to 2,047 behind
(`WG_REPLAY_BITS` = 2,048). A packet reordered by more than that, as on a switch between DERP
and a direct path at hundreds of Mbit/s, is dropped by us and accepted by the reference. The
filter is 264 bytes per keypair instead of about 1 KiB: 768 bytes less per keypair, 2,304 per
session of three keypairs, 576 KiB at 256 sessions.
