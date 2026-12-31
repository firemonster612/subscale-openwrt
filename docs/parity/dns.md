# Exit nodes

The CLI lists country/city groups, highest-priority city choices, country Any rows,
selected lower-priority peers, country filters and the suggestion hint. Suggestion
uses recent DERP latency with region-ID ties, then geographic proximity within
100 km and location priority; eligible previous suggestions remain sticky. Random
choices use OS entropy, as the reference's default rand/v2 seed does. Traffic
steering uses location priority and the reference's self-ID-seeded rendezvous hash.
The existing prefs schema carries AutoExitNode and InternalExitNodePrior; automatic
selection runs on netmap and preferred-DERP changes. Toggle restores manual and
automatic choices. Status reads Active from magicsock's last external send.

`exit-node` compares all eight daemon combinations and both cross-CLI combinations.
Its single eligible suggestion removes timing/random variation for both clients;
location fixtures preserve the full output bytes, including Unicode widths and
priority ties. Name/FQDN/IP selection, auto selection and remembered toggles run
alongside real internet routing and LAN-access checks. The `exit_suggest` oracle
calls the production Go selector, with deterministic ties, over 5,000 generated
DERP, geographic, stickiness, reachability and traffic-steering cases. New endpoints
also participate in localapi-permissions and localapi-head.

Managed suggestion allowlists and managed exit-node edit checks are implemented.
Recent latency history is bounded to sixteen reports
covering the reference's ordinary 305-second window; additional event-triggered
rounds replace the oldest report.

## Routecheck

Routecheck probes routers that advertise the same prefix in `AllowedIPs`,
including exit routes. Both reachability capabilities enable automatic refreshes
on router changes and network rebinds. The debug force knob overrides the
capabilities. The LocalAPI can also request a refresh, with five concurrent Disco
pings and a default five-second timeout per peer.

Traffic-steered exit-node suggestions use the cached report. Subnet forwarding
keeps the route manager's existing tie break, as it does in v1.104.7.
The `ping-subnet` comparison exercises text and both JSON formats and the LocalAPI with two
routers, then disconnects the selected router and checks the report and forwarding.

# DNS

`dns status` supports `--all` and `--json`; `dns query` supports `--json`.
Both GET endpoints, `dns-osconfig` and `dns-query`, require write access.

`dns-cli` compares text, JSON, exit codes and LocalAPI bodies with the pinned
reference. It covers MagicDNS A/AAAA/PTR, extra records, NXDOMAIN, split DNS,
empty answers, NOTIMP, query arguments and access methods. `localapi-permissions`
checks write permissions.

## Linux DNS managers

| Reference manager | Selection and diagnostic output |
| --- | --- |
| Direct | Ordinary resolv.conf, no resolvconf executable, or a resolved/NetworkManager header with neither the exclusive stub nor NSS resolve ahead of dns. The API reports the backup while Tailscale owns the file and the live file otherwise, excluding the two Quad100 addresses. |
| Debian resolvconf | A resolvconf header and a Debian resolvconf command. The API reports records in `list-records` order, excluding `tun-tailscale.inet`. |
| Openresolv | A resolvconf header and a non-Debian resolvconf command. The API reports `resolvconf -l` over the other interfaces, excluding `tailscale` and the two Quad100 addresses. |
| systemd-resolved | A resolved or NetworkManager header with only the resolved stub, or NSS resolve ahead of dns, except when the NetworkManager probes select another manager. The API returns 500 with `getting OS base config is not supported`. The CLI renders the platform unsupported message in text and JSON. |
| NetworkManager | The reference can select the D-Bus manager with resolved in use and NetworkManager 1.26.0 through 1.26.5. For a resolved-owned file it additionally requires NetworkManager's DNS mode to be `systemd-resolved`. The API reads `DnsManager.Configuration`, skips the Tailscale interface, sorts by priority, and deduplicates resolvers and search domains. The first negative-priority record is exclusive. Ordinary NetworkManager ownership uses direct mode. |
| No-op | Ordinary userspace networking and the reference's ARM JetKVM special case. Returns the same unsupported diagnostic as resolved mode. Synology userspace is a reference exception that creates the OS manager. |

The CLI displays the reported nameservers and search domains. `--all` also
shows match domains, which are empty for these Linux managers. `dns-os` compares
both diagnostic formats and raw LocalAPI output in mount and network namespaces.
It covers writable, symlinked, bind-mounted and read-only direct files, both
resolvconf layouts, resolved stub and NSS selection, and userspace networking.
The Debian fixture uses ordered interface files and runs the installed libc hook.

SmartOS and stock OpenWrt use procd and do not ship systemd-resolved or the legacy
NetworkManager service. The router profile omits `resolved` and `dbus`. On desktop
Linux, the full build programs resolved over D-Bus using libsystemd when available
and reapplies the link settings when resolved restarts. Desktop systems with legacy
NetworkManager 1.26.0 through 1.26.5 and resolved configured are outside the
verified manager set. The C builds have no NetworkManager D-Bus client to read
its DnsManager configuration or update the Tailscale link. JetKVM's 32-bit ARM
image and Synology's userspace exception are outside the SmartOS and OpenWrt builds.

With MagicDNS and no global resolver, Quad100 forwards the default route to the
OS base nameservers and appends the base search domains after the tailnet's.
Direct mode reads the live file when a DHCP client replaces it and the saved
original while its generated file is installed, including after a crash.
Debian resolvconf reads its ordered interface records except `tun-tailscale.inet`.
Openresolv reads the combined snippets except `tailscale`. Both reread these
records on DNS reconfiguration. Without a base nameserver, startup leaves
the OS resolver alone and retries. Neither Quad100 address is an upstream.

When built with resolved support, Subscale configures the Tailscale link when a
recognized owner uses only the resolved stub or NSS uses resolve before dns.
Direct mode does not restart systemd-resolved after writing or restoring the file.

## DNS query

The diagnostic forwarder races UDP and TCP. The `dns-cli` upstream sends a
truncated first reply, serves a TCP answer over 60 KiB, returns TC when TCP fails,
and stays silent to exercise the ten-second deadline. The scenario compares
SERVFAIL, pre-login SERVFAIL in `dns-os`, name validation, and the reference's
answer formats including embedded NULs in TXT, SOA, OPT, SVCB, HTTPS and raw
resource types.

The DNS-over-TCP length prefix bounds each wire answer at 65,535 bytes. Ten
seconds and the existing eight query slots, each with up to four upstreams, bound
live forwarding work. LocalAPI base64-encodes the packet in 48-byte input pieces.
Large replies use the existing two anonymous-file snapshot slots, each capped
at 4 MiB, and the socket drains one piece at a time. The encoded wire answer is
at most 87,380 bytes. Resolver metadata comes from the bounded DNS policy arena.
The CLI's shared HTTP response storage covers the base64 answer and up to
six times the resolver arena for escaped metadata. It keeps one 65,535-byte
wire message for name compression pointers and one record's text,
bounded at `13 × 65,535 + 1,536` bytes for option formatting and escaped names.
Text output walks the records for tab alignment. JSON output is written in
2 KiB chunks. There is no full rendered-answer buffer.

OS DNS reads retain the existing 4 KiB normalized base-config bound, with up to
16 nameservers and 64 search domains. Resolvconf reads at most 1,023 bytes of
interface names, with at most 31 non-Tailscale snippets for openresolv.

The engine stages each netmap DNS snapshot in a 160 KiB arena. On overflow
it retains the last valid snapshot and logs the limit once until a snapshot
fits again. The installed arena reserves another 8 KiB for OS base resolvers.

Exit DNS honours `UseWithExitNode` on global NextDNS profile addresses after
conversion to DoH. Profile addresses that share a URL keep the override if
any of them is marked.
An exit peer advertises DNS proxy support through capability version 26 or
later, or through a nonzero `peerapi-dns-proxy` service.

`force-register-magicdns-ipv4-only` registers only the IPv4 Quad100 address
on IPv4-capable nodes. `TS_DEBUG_MAGIC_DNS_DUAL_STACK` restores both service
addresses. IPv6-only nodes continue to register their IPv6 service address.

For external DNS, Go retries truncated UDP replies over TCP on the same server.
Our resolver ends that family lookup with EMSGSIZE. Go normally sends A and AAAA
queries concurrently. Ours sends AAAA after A completes. Go honors resolv.conf
`timeout` and `attempts`. Ours waits up to five seconds per attempt and makes two
rounds through the nameserver list.

# Quad100 TCP

DNS on TCP 53 uses lwIP through `conn` in TUN and userspace modes. TUN mode also
intercepts Quad100 before the outbound filter. The `quad100-tcp` scenario compares
IPv4/IPv6 MagicDNS, upstream and multi-segment answers, and HTTP GET/HEAD/error
responses with the pinned reference in every CLI/daemon pairing.

Forwarded UDP answers are received up to 4095 bytes. A reply above the
client's advertised EDNS size (512 bytes without EDNS) keeps its payload
and sets TC. If the upstream datagram exceeds the receive cap, the C
forwarder drops incomplete records for UDP clients and fixes the counts.
TCP clients receive the raw capped UDP prefix if the TCP retry fails.
The C forwarder starts up to four upstream attempts per query and returns
REFUSED when all four refuse, even if the route contains more resolvers.
The reference races the entire resolver list.
In userspace mode, UDP to a tailnet or subnet resolver uses lwIP, as does its
TCP retry. DNS can hold up to 16 of the 64 lwIP connection slots. It opens the TCP
leg on truncation, a UDP error, or the 2 s fallback timer
(`DNS_FWD_TCP_FALLBACK_MS`). lwIP 2.2.1 has no UDP PCB callback for ICMP port
unreachable, so an upstream's UDP refusal triggers TCP only when that timer fires.
`us-dns-peer` queries peer resolvers with an unreachable kernel route to the tailnet.
DoH over HTTP/2 limits pre-header REFUSED_STREAM to one replay of the POST
(Go can retry a replayable request more than once).
The C DoH client rejects redirects, while the reference follows 301/302/303
as GET and replays POST for 307/308, subject to Go's ten-redirect limit.
HTTPS DNS resolvers require TLS 1.3, matching the reference.
Quad100 validates UDP checksums on TUN input. The reference's RXChecksumOffload
rejects an omitted IPv4 UDP checksum before the packet reaches gVisor, despite
gVisor's UDP validator supporting omission on IPv4.

Quad100 port 80 serves the management API and the pinned web frontend.
`RunWebClient` controls remote exposure on port 5252. When control sends
`disable-web-client`, the daemon returns to the basic status page on Quad100.
The `web-client` scenario covers this transition, management sessions and the
frontend. It compares the index, font, JS and CSS by SHA-256 and checks their
content type, cache and encoding headers. JS and CSS stream through libzstd
for clients that request identity encoding. The server closes connections after
each reply and bounds browser sessions, request bodies and decompression windows.
With `ts_omit_webclient`, TCP connects to port 80 but
receives no HTTP response unless control enables the basic status page.
Port 8080 closes each accepted stream without an HTTP response, matching the
reference's disabled Taildrive handler. The Taildrive listener remains D3 work.
With `ts_omit_netstack`, Quad100 TCP 53/80/8080 times out, matching the tagged
reference. The omitted startup and TCP comparisons are part of `make check`.
