# Metrics, netcheck and bugreport

The CLI frame dispatches netcheck, metrics print/write, debug metrics and
bugreport. Netcheck uses the daemon's STUN/port-mapping engine with separate CLI
sockets. It supports text, JSON, JSON-line, repeated reports, verbose region
identifiers, explicit address/port binding and the legacy environment bind.
The report has all 21 reference JSON keys, with optional booleans encoded as
bool/null. JSON timestamps use UTC and text timestamps use the local timezone.
Unsuccessful UDP binds leave the other address family and fallback probes
available. A missing or empty daemon
DERP map falls back to the default map over verified HTTPS, read into a body of at most
64 KiB.

The CLI and the daemon share the reference's STUN probe plan, described under
[Netcheck rounds](peers.md#netcheck-rounds): which nodes, how many tries and when,
with hostname-only nodes resolved through the bounded resolver.
When STUN returns no addresses, HTTPS measures the DERP latency endpoint and
ICMP probes eligible IPv4 addresses. Full reports use an HTTP captive-portal
check when UDP fails, and in verbose mode, and preferred DERP selection uses the
best latency per region in bounded recent history. Verbose reports include STUN, captive portal and fallback
logs. The reference can start captive checks while slow STUN probes are still running.

The user registry exports home DERP, health, advertised/approved routes, packet
and byte totals by path, and dropped-packet reasons. Send errors, WireGuard-only
and omitted-UDP sends are counted. Filter drops and failed TUN writes add only
counter hooks to the engine. The internal registry adds daemon counters and
gauges for control maps, watches, profiles, DNS, port mapping, DERP, disco and
WireGuard. The registry uses fixed storage. Uploads have 32 slots
with 127-byte ASCII names and match add/set, counter/gauge, name-collision and
error behavior. File publication uses a same-directory temporary file, chmod
0644 independently of umask, fsync and atomic rename, rejecting nonregular
existing destinations.

Bugreport logs markers, notes and health. The logging-disabled sentinel matches
exactly. Record mode holds a chunked request open until Enter and logs the start
marker before waiting. It returns both markers when recording ends. Disconnect
cancels its pending timer and logs an end marker. Without logtail, the log ID is
zero, as the reference's.

The default Linux reference exports 329 client series in the `metrics-netcheck`
scrape before uploads. Subscale exports 296 of those series with matching types.
Both export 26 user samples in this scenario. Serve service and relay transport
labels appear when those features handle traffic.

The client registry counts control map rebuilds and incremental updates, peer
patch fields, backend delta mutations, filter and profile updates, and
WireGuard session states. DNS counts include rejected exit-node names,
forwarding and DoH errors, and pool exhaustion. Linux DNS publishes a gauge for
the first selected mode: direct, systemd-resolved, openresolv or Debian
resolvconf. NetworkManager mode awaits an OS configurator. Route checks count
refreshes, reports and probe outcomes. The TCP forwarding pool reports global
and per-client drops separately. A 4via6 destination refused by target-address
policy has a separate counter from route lookup. The `4via6_allow_local` gauge
appears when a 4via6 flow loads a nonempty host-scoped override list.

The reference registers SetDNS and core PeerAPI counters even when the
corresponding call is disabled by a build tag. ACME challenge counters and the
Serve, Taildrop and Wake-on-LAN PeerAPI counters follow their owning feature.
The balanced tier omits client metrics and exports user metrics; eco omits both.

The packet path counts TUN wrapper inputs and drops, DERP sends and peer-gone
reasons, cached peer contacts, relay allocation and key mismatches, and TSMP
disco key changes. Linux UDP and TUN counters use kernel drop totals. The
serialized DERP sender and Linux kernel loopback leave the reference's DERP
shutdown-race and OS reflection series at zero.

Client metrics register sized disco replies and UPnP AddPortMapping faults on
first use. The six reference wire MTUs each have a counter. Up to 16 additional
explicitly requested sizes retain their own counters. UPnP retains the first
16 distinct SOAP fault codes for the process lifetime and omits new series
after that. Existing codes keep counting. The reference's map is unbounded.
AppConnector registers its
write-rate and route-count buckets when a write closes a nonempty one-minute
window. The TUN transmit-drop series appears after the first successful
kernel stats poll. It is absent when the feature is omitted or no kernel TUN
exists. Port-mapping series follow the portmapper tag.

The daemon counts a captive-portal detection when a probe raises a new
health warning. The counter follows the captiveportal build tag.

The remaining 33 series in this scrape correspond to the Go Auto control
queue, DNS forwarding and cache fallbacks, Windows user lookup, tsdial's
system connection registry, the in-process watch bus, BPF disco receive,
UDP lifetime probes, daemon HTTPS netcheck fallback, legacy profile
migration, SSH forwarding and SFTP, and conn25 DNS transit rewriting.
Go runtime gauges and NetworkManager DNS configuration also have no producer.
Peer MTU discovery uses the existing disco probe counters and gauge. Netlog,
Taildrive and the web client add no client or user metric series in the
reference. Serve HTTP/2 uses the existing per-service byte totals.

`debug metrics --watch` scrapes once a second and prints aligned text deltas.
The `metrics-watch` scenario compares exact CLI output on the same scrapes and
terminating LocalAPI error. The CLI tracks up to 4,096 series and 256 KiB of
series names in its existing scratch buffer. Small-peer builds with less than
512 KiB of scratch use 1,024 series and 32 KiB of names.

The smallest buildable omitted set is clientmetrics,syspolicy. Clientmetrics
alone fails in the pinned util/syspolicy/internal/metrics package with undefined
clientmetric.Type, TypeGauge and TypeCounter. featuretags.go declares no such
dependency, but syspolicy omission removes that package from the command
binaries' dependency graph. The two-tag reference builds unpatched and all four
metrics-netcheck CLI/daemon pairings pass. The Makefile runs this exact set as a
full-gate omission matrix; the individual clientmetrics C build still compiles.

`metrics-netcheck` compares names, types, labels, counter changes on an
updated and repeated signed peer, and link counters on duplicate address
notifications and a secondary interface going down. The `metrics-omissions`
scenario compares feature registrations in the full build and with ACME,
Serve, AppConnector, portmapper, captive portal or TUN device stats omitted.
`health-captive` compares the daemon counter across detection and recovery.
The multicast probe checks the TUN output and filter-drop counters.
`tsmp-disco-key` checks key advertisements and a sized discovery probe.
`debug-core` checks changed UPnP metadata and the SOAP fault counter on a
permanent-lease retry.

The scenario also compares
JSON report values after normalizing timings and allocated ports, plus a signed
gauge change in watch mode. It proves explicit and legacy UDP binding,
hostname-only STUN, HTTPS and ICMP fallbacks, and captive-portal detection.
It also covers uploads, atomic file writes under umask 077, text and
verbose STUN and report logs, full and incremental JSON lines with an avoided
region, and bugreport recording in all four
CLI/daemon pairings. LocalAPI HEAD and permissions also have all four pairings.
`debug-userspace` and `us-peerapi` compare the peer patch counter and PeerAPI
request counters. `magicdns` and `magicdns-off` compare resolver decision
counters. `cert` and `cert-renew` compare ACME starts, results and control DNS
requests. `ssh_accept` and `us-ssh` check the session gauge while two sessions
are live.
`netcheck-plan` gives the daemon a region listed by HostName alone and one whose
first node never answers, and compares the latencies and home DERP it reports to
control after a full round and after an incremental one.
A forced multicast probe materializes the dynamic drop label on both daemons
before scraping, avoiding dependence on incidental kernel traffic.
Unit tests cover upload-pool exhaustion and counter/gauge values, WireGuard
handshake and replay counts, drop reasons
including the metadata-address exception, and shared latency selection and asynchronous completion with an empty probe map.
A live CLI run without a daemon fetched the public default map, completed STUN
and produced the 21-key JSON report.

## Peer MTU discovery

| Feature | Status | Gap |
| --- | --- | --- |
| Automatic peer MTU discovery | done | Linux enables UDP don't-fragment and probes 1280, 1360, 1400, 1500, 8000 and 9000-byte wire MTUs. |

The self node's `peer-mtu-enable` capability turns on probing. An explicit
`TS_DEBUG_ENABLE_PMTUD` value takes precedence. Endpoint discovery and unsized
CLI pings probe UDP paths. DERP, heartbeats and explicitly sized CLI pings keep
their single-ping behavior. The largest answered probe informs path selection.
The TUN MTU stays at 1280.
On rebind with discovery already enabled, Tailscale v1.104.7 leaves the
new UDP sockets at the OS default fragmentation settings.

`peer-mtu` compares CLI pings and probe counters on a 1500-byte IPv4 link across
all CLI and daemon pairings. Magic endpoint unit tests cover the IPv4 and IPv6
probe sizes and the learned MTU.

# Debug commands and diagnostics

The CLI frame retains the reference's debug commands when `debug` is omitted.
Only the daemon debug routes, history and diagnostic state are removed. The
independent portmapper follows `debugportmapper`; clearing cached maps follows
`cachenetmap`. Omitting `debugeventbus` removes the reference's HTTP debugger
integration, not its LocalAPI bus routes. The latter still require `debug`.

`debug-core` executes every backed command and action through all four CLI/daemon
pairings. It covers TCP success/refusal, UDP, the reference's IPv6 address error,
DERP TLS/DERP-key/captive-portal/STUN diagnostics, initial status, health and
policy, notification injection, peer patch promotion, live engine updates,
peer endpoint transitions, large filter snapshots,
large inbox downloads, long developer-store forms and nondefault pretty prefs.
The shared permission and HEAD scenarios include debug endpoints. Values with
runtime identities, times or allocated ports are normalized; large filter
bodies are compared by a hash of their parsed JSON. Runtime-only stubs are
explicit exceptions to comparison with a full Go runtime.

`debug-portmap` uses independent enabled PMP/PCP and UPnP gateways and compares actual
protocol probes, mapping, callback and release logs in all four pairings.
The diagnostic mapper does not reuse the daemon's mapping. Gateway/self and
protocol overrides, duration, cancellation, DisableUPnP and HTTP tracing use the
normal mapper. UPnP discovery, root metadata, selected service, external IP and
SOAP progress logs match the reference fixture. HTTP tracing includes the actual
root-description body. The scenario asserts the mapped address and port for each
protocol, compares the CLI's address and type errors and the endpoint's duration
errors, and verifies that an explicit zero CLI duration uses the five-second
default. It also compares IPv6 overrides, the interface summary when the gateway
is missing, and UPnP with tracing off. Overlapping PMP and PCP requests must both
finish with their own mapping and release log. The mapper pool has eight slots,
matching the LocalAPI connection limit.

Explicit stub outputs and backend limits:

- `cli-headless` compares hostinfo's Linux fields, invalid `ts2021` port and profile
  duration, desktop and appliance preflight, and updater checks. Hostinfo omits Go
  architecture and runtime fields. The native executable returns `no Go build info`.
- `debug-ts2021` runs the CLI without a daemon. It compares key discovery, Noise
  upgrades over HTTP and HTTPS, ACE CONNECT, dial-plan racing, DNS fallback,
  address and port overrides, and both key-fetch and Noise failures. The harness
  imports the pinned reference's optional ACE registration for this scenario.
  The stock reference CLI has the ACE key-fetch dialer but lacks the ACE candidate
  registration. The C CLI enables both paths when debug is built.
- Building with `OMIT=debug` keeps the `ts2021` command and flag validation but
  omits its standalone transport. The C probe limits plans to 16 candidates and
  64 KiB of JSON, and a successful whoami body to 64 KiB. It uses direct or ACE
  connections and the platform resolver. It does not implement the reference's
  environment proxy selection or every Go TLS and DNS diagnostic.
- `debug component-logs` and its LocalAPI route persist and restore the expiry
  of magicsock and syspolicy logging. Magicsock logs endpoint refreshes while
  enabled. The Linux policy file is loaded at daemon startup. As in the headless
  reference without a sockstats logger, `sockstats` returns the unknown-component
  error. `debug-core` compares the CLI, LocalAPI and automatic disable message.
- `goroutines` stays registered when debug is omitted. Write denial is
  `goroutine dump access denied\n`. Authorized calls return HTTP 501
  `feature not included in this build\n` in the absence of Go stacks. The full
  reference prints a goroutine dump. `pprof` returns the reference's
  unavailable-platform HTTP 503 `not implemented on this platform\n`.
- The C event loop has no Go event bus. The reference's absent-bus branches give
  `debug-bus-events` HTTP 204 and graph and queues HTTP 412
  `event bus not running\n`. Full reference daemons have a bus even before login.
  Other methods return HTTP 405 `GET required\n`. Omitting debug removes all three routes.
- UserDial uses the shared conn backend for TCP and UDP over lwIP. SystemDial
  uses host sockets with the bypass mark. PeerDial and BareDial use unmarked
  host sockets as in Linux Tailscale. UDP diagnostics open the socket without
  sending a datagram. In `debug-userspace`, an unreachable kernel route blocks
  host-socket dials while UserDial reaches a peer over lwIP. The same scenario
  relays UDP echo through the LocalAPI `ts-dial` upgrade.

`debug-core` compares the CLI and LocalAPI DERP reports for TCP refusal,
network unreachable, missing DNS names, bad certificate pins, unknown
authorities, hostname mismatch and non-TLS records. It compares unanswered
STUN, failed STUN sends and replies from a different port. It also compares
rejected upgrades with the first 1 KiB of the response body, invalid and closed
DERP greetings, and alternating server keys across five connections. A probe
records a key as soon as ClientInfo has been sent, while the daemon's relay
transport still requires authenticated ServerInfo before carrying traffic.

DNS errors name the resolver that returned the error. Failed DERP dials report
the attempted address and socket error. OpenSSL and Go can select different
certificate-chain errors or describe TLS alerts differently.


Diagnostic JSON replies (`current-netmap`, `peer-disco-keys`, packet filters, tailnet
lock, rejects, endpoint history) are written in steps straight into the connection's
output buffer as the client reads, as `status` is: one peer or user per step, other
members whole, so no reply is copied in full. Each step reads the current netmap, so a
netmap that changes partway through a reply shows its old peers before the change and its
new ones after, in ID order, and a reply whose netmap is gone ends with an error. A packet
filter reply, one rule per step, ends with the same error if a netmap update moves its rules
partway through it (any update but a per-peer one applied in place), where the reference
sends the whole filter it started with. A
member larger than the output buffer is sent in parts that must repeat each other, or the
connection closes. Endpoint history has
8192 compressed records, a 256 KiB value ring and at most 16 shadow endpoints
per peer. Exceeding a diagnostic bound returns an explicit error. DERP reports
have two jobs and at most 64 messages sharing 64 KiB of text per job; dial types have four
jobs of four transports. Developer admin checks have four child slots and a
three-second deadline. Store values are at most 16383 bytes. Long LocalAPI
request lines and request bodies share the existing 18432-byte request buffer.
CLI input and encoded store forms are each at most 64 KiB.

Break-TCP shuts down matching sockets so their event-loop owners can release
state safely. The reference closes raw descriptors directly; both break live
connections, while the C path preserves descriptor ownership.

## IPN notifications

`debug watch-ipn` opens the bus even with a negative count. It prints
`Connected.` and reads zero messages in that case. The LocalAPI `debug` action
`notify` decodes typed fields, strips private keys from prefs and applies each
watcher's subscription, profile deduplication and health-action handling.

| `ipn.Notify` field | When the pinned backend sends it |
| --- | --- |
| `Version` | Every message. Debug injection can supply a nonempty replacement. |
| `SessionID` | Initial or resumed `NotifyInitialState` snapshot. Subsequent live messages omit it. |
| `ErrMessage` | Control errors, a required-logging refusal and a terminal bus overrun. The Windows backend also sends ownership errors for another signed-in OS user. |
| `Suspended` | A slow watcher that requested `NotifySuspendWhenBehind` must resume before receiving another snapshot. |
| `LoginFinished` | Control completes login. |
| `State` | Initial opt-in and backend state transitions. |
| `Prefs` | Initial opt-in, start, edits and control preferences changes, with private keys cleared. |
| `SelfChange` | A full netmap publishes its self node. |
| `InitialStatus` | Initial or resumed opt-in, with peers when the watcher requested peer changes or patches. |
| `PeerChangedPatch` | An online or last-seen mutation, or a delta with a peer upsert or removal. That event includes the accompanying DERP and endpoint mutations when the watcher requests patches. |
| `PeersChanged` | Full netmap peers and incremental peer upserts. Changes-only watchers also receive current nodes for patches. |
| `PeersRemoved` | Explicit peer removals or peers missing from a replacement netmap. |
| `UserProfiles` | Full maps, control profile deltas and replay for upserted peers. A watch drops identical profiles until the self identity changes or the watch resumes. |
| `PeerState` | An opt-in snapshot and WireGuard handshake, establishment, expiry and removal transitions keyed by stable ID. |
| `Engine` | WireGuard status callbacks, including a request every two seconds for engine subscribers. |
| `BrowseToURL` | A new login URL and a NeedsLogin initial state with a URL. |
| `FilesWaiting` | Taildrop annotates a live notification when the inbox contains received files. |
| `IncomingFiles` | Taildrop completion broadcasts the active receive list. v1.104.7 copies to the file writer directly, so `Received` stays zero. Direct-file mode is platform-specific and absent here. |
| `OutgoingFiles` | Taildrop start, progress and completion on the sender. The declared initial-outgoing-files bit does not produce an initial payload in v1.104.7. The native daemon keeps 16 reports and replaces the oldest completed one when full. Multipart file-put has no native handler. |
| `LocalTCPPort` | macOS Network Extension frontend only. This Linux daemon has no extension. |
| `ClientVersion` | The reference has a live and initial producer for update-enabled clients, but control publishes a value and ipnlocal subscribes to a pointer. A control update in the pinned daemon leaves the field absent. |
| `DriveShares` | Taildrive share changes and an opt-in initial snapshot when sharing is enabled. The last removal and loss of the sharing capability publish an empty list. |
| `Health` | Initial opt-in and changes to active warnings. Control messages and native warnings also appear in status and c2n `/debug/health`. Watches without `NotifyHealthActions` get the action appended to Text, with the original ETag. |
| `SuggestedExitNode` | Initial opt-in and changes to the selected suggestion. |
| `Policy` | Initial opt-in and effective policy changes. The native Linux policy file is read at startup and has no runtime change producer. |

`debug-core` compares typed injected values, peer promotion and profile
deduplication. `debug-userspace` compares live peer updates, sync health,
the established WireGuard state, typed injection and negative counts in the
mixed pairing. `taildrop` compares outgoing and incoming completion in both
mixed directions.

### Health warnings

IPv4 bind exhaustion, home DERP selection and reachability, DERP frame stalls
and server errors, stalled map responses, exit node SNAT, DNS base reads,
legacy DNS apply errors, failed DNS SELinux relabels and posture serial collection
failures have native producers.
The DNS forwarding warning becomes visible 15 seconds after a query reaches
its deadline without an upstream result. SSH checks `getenforce` when validating enabled SSH
preferences and accepting a connection. TLS verification tracks self-issued
certificate failures for up to eight server names. Debug builds also report
known appliance issuers and certificate email addresses.

While the backend is Running, two seconds of impaired connectivity can
trigger a captive-portal probe. The daemon tries the preferred relay's HTTP
endpoints first and clears the warning when the probe or connectivity recovers.
Full builds check NetworkManager's version and DNS plugin over D-Bus when it
owns a resolved stub. Subscale still configures DNS through resolved in that
case.

Control DisplayMessages patch by ID. Individual null values remove messages,
and a null wildcard clears all messages before the other updates. Legacy
Health supplies messages when that set is empty. Status appends the control
texts in lexical order. Action validation follows the official and custom
control policies for absolute HTTP(S) URLs.

The `health-warnings`, `health-dns`, `health-dns-forward`, `health-captive`,
and `health-tls` scenarios compare both status formats, IPN bus notifications
and c2n health against the pinned client. Producer units also exercise
the forwarding delay, SELinux recovery, TLS host isolation, portal detection,
and NetworkManager's compatibility range.

Subscale has no WireGuard-Go receive goroutines or envknob file loader. The
pinned release does not emit an unstable-build
warning, and its ClientVersion
event type mismatch prevents the update Warnables from receiving control
updates. Clock skew affects expiry in the reference without a Warnable.

### IPN bus queues

Each watcher has a queue of 128 notifications plus the one it is sending, as
ipnlocal's `make(chan *ipn.Notify, 128)`. A notification the queue cannot take makes the
watcher fall behind: suspended with `NotifySuspendWhenBehind`, otherwise closed with
`IPN bus consumer fell behind; closing watch`. Nothing is dropped otherwise, whatever a
notification's size, and a watcher never affects another watcher or another endpoint.

Serialized notifications live in one memfd ring that holds two of the largest notification,
an initial one with the prefs and every peer's status (about 950 bytes a peer), rounded up to a
power of two: 4 MiB at 1,024 peers, 256 KiB at eco's 64. The harness counts its pages as
RAM. Watchers given the same bytes for a notification share one copy, so a netmap is stored
once for all watchers with the same subscription and the same profiles already sent. Queues hold 8 watchers × 129 entries of 8 bytes (8.3 KiB).

Deliberate difference: the reference queues pointers to notifications and has no memory
bound. When the ring has no room for a new notification, the watchers holding its oldest
bytes fall behind, and the store frees them. A watcher caught up with the bus holds nothing
older than the notification being sent, so it is never the one chosen. A watcher evicted
while partway through sending a line cannot finish it: its body ends at once, after the
partial line, instead of with the last ErrMessage or `Suspended`. The
`unit_localapi_bus` test pins this: two watchers that stop reading notifications of two
sevenths of the ring are cut off once the ring is full, while a third watcher, a new watcher
and a snapshot reply carry on.

Deliberate difference: a watcher whose client may not write (not root, the daemon's user or
the operator) falls behind once it holds more than the largest notification plus 64 KiB,
though the ring has room, so a local user cannot fill it with watchers that stop reading. It
keeps the line it is sending and ends with the reference's last line. `unit_localapi_bus`
pins this too.

## Packet capture

`debug capture` streams pcap 2.4 with link type USER0 from `POST /localapi/v0/debug-capture`.
`-o -` uses stdout, `-o FILE` writes a file, and the default launches Wireshark with
the reference Lua dissector. The tap records outbound TUN packets before filtering and
inbound packets after masquerade DNAT, including the original destination when rewritten.
It also records netstack output, MagicDNS replies and decrypted magicsock disco packets.
Each DERP connection can spool one oversized disco frame in a memfd of up to 32 KiB,
the size of one LocalAPI output buffer. `OMIT=capture` removes the taps, command and route.

Each reader uses one of the eight existing LocalAPI connections.
Readers with full output buffers lose whole records because a stalled reader must never
block the single event loop or the data path.
`debug-capture` compares the pcap header, TUN and MagicDNS paths and disco record framing
over the CLI and LocalAPI.

## Connection rejects

`GET /localapi/v0/debug-rejects` and c2n `GET /debug/rejects` return the same JSON.
The `debug-conn-reject` self-node capability enables recording. The filter records
TSMP rejects it sends. With debug built, the engine also records received rejects
and five-second TCP open timeouts. An event matches on direction, protocol, peer
IP and reason. Another occurrence updates the count, last time and endpoints and
moves the event to the end. Disabling recording preserves the existing history.

History holds 256 entries per direction in oldest-to-newest order, matching Linux
Tailscale. Up to 1,024 pending TCP flows share one timer. At capacity, the next new
flow goes untracked. Stopping the engine clears pending flows. Event timestamps
use the daemon's local offset.
`debug-rejects` compares TSMP rejects, repeated timeout batches, probe suppression
and a full history through both endpoints.
