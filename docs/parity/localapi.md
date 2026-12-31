# 2. LocalAPI endpoints

Path prefix `/localapi/v0/`. Server rules already matched by `src/localapi/localapi_routes.c`:
method set, wrong-method reply, write-permission denial text. Every new endpoint is one
route row plus a handler, and must join `localapi-permissions` and `localapi-head`.
The Unix-socket root `/` is intercepted by `ipnserver.serveHTTP` before the LocalAPI
handler and returns its HTML status page. `serveLocalAPIRoot` has a `tailscaled\n`
body, but is not the handler reached on the production Unix socket. ipnserver also
answers `GET /server-status` (`{}` once the backend is up; 404 "feature not included in
this build" without debug), any CONNECT (405), and every other path outside `/localapi/`
(its plain 404), all for any Host.

Connections, by design: the reference serves every client that connects, each on its own
goroutine. Ours keeps at most `MAX_CONNS` (8) connections. A non-root uid holds at most
half of them and slot zero is kept for root. A new client in a full table displaces the
longest-idle one; only root displaces a busy one (a non-root bus watcher). Root is served
unless its own busy connections fill the table; a refused client sees its connection
closed.

| endpoint | st | sz | methods | perm | used by | note |
| --- | --- | --- | --- | --- | --- | --- |
| status | have | M | any | R | status, up, down, ip, many | `peers=false` supported |
| prefs | have | M | GET HEAD PATCH | R, W for PATCH | up, down, set, get, debug prefs | |
| check-prefs | have | S | POST | W | up, set | |
| start | have | M | POST | W | up | |
| login-interactive | have | S | POST | W | up | |
| logout | have | M | POST | W | logout | |
| ping | have | M | POST | none | ping | |
| watch-ipn-bus | have | L | any | R | up, wait, debug watch-ipn | stream; each watcher queues 128 notifications as the reference's channel, and one that falls behind is closed with the reference's last ErrMessage, or suspended with `NotifySuspendWhenBehind`. The queues' shared store is bounded: see [IPN bus queues](diagnostics.md#ipn-bus-queues) |
| check-ip-forwarding | have | S | any | R | up | |
| check-udp-gro-forwarding | have | S | any | R | up | |
| / | have | S | any | none | probes | Unix-socket ipnserver HTML status page; HEAD suppresses the body |
| whois | have | S | any | R | whois, whoami, serve | `addr`, `proto` query |
| peer-by-id | have | S | any | R | GUI clients | |
| user-profile | have | S | any | R | GUI clients | |
| derpmap | have | S | GET | none | netcheck, debug derp-map | |
| dns-config | have | S | any | R | dns status, kubeconfig | |
| dns-osconfig | have | S | GET | W | dns status | [Linux manager coverage](dns.md#linux-dns-managers) |
| dns-query | have | M | GET | W | dns query | [Streams large responses](dns.md#dns-query) |
| cert-domains | have | S | any | R | cert, serve | read of netmap DNS |
| services | have | S | GET | none | service list, ip | |
| check-so-mark-in-use | have | S | any | R | serve | |
| set-udp-gro-forwarding | have | M | any | W | GUI, `up` hint | ethtool |
| profiles/ | have | M | GET PUT POST DELETE | W for all, even GET | login, switch | list, current, new, get/switch/delete by ID; at most 8 saved profiles |
| reset-auth | have | S | POST | W | GUI | clears profiles, prefs and machine key |
| set-expiry-sooner | have | S | POST | W | debug set-expire | |
| shutdown | have | S | POST | W | updaters, tests | |
| reload-config | have | M | POST | W | debug reload-config | |
| disconnect-control | have | S | POST | W | tests | |
| resume-ipn-bus | have | S | POST | R | GUI clients | restarts a watch from its initial notification; `localapi-head` suspends and resumes one |
| suggest-exit-node | have | M | GET POST | none | exit-node suggest | |
| set-use-exit-node-enabled | have | S | POST | W | GUI | remembers manual and auto exit nodes |
| usermetrics | have | M | any | none | metrics print/write | fixed registry; counters and route/health gauges |
| metrics | partial | M | any | W | debug metrics | The one-node scrape has 295 of 329 reference client series before uploads. [Coverage and gaps](diagnostics.md#metrics-netcheck-and-bugreport) |
| upload-client-metrics | have | S | POST | none | GUI clients | |
| dial | have | M | POST (upgrade ts-dial) | none | nc, ssh | kernel TCP, four concurrent streams, MagicDNS names/IPs; non-tailnet addresses return Dial-Self |
| id-token | have | S | any | W | id-token | control round trip |
| bugreport | have | M | POST | R | bugreport | Linux hostinfo, Tailnet Lock report, doctor and recording, optional logtail |
| policy/ | have | S | GET POST | R | syspolicy list/reload | |
| update/check | have | S | GET | none | GUI | returns `RunningLatest` when unknown |
| alpha-set-device-attrs | have | S | PATCH | W | none | |
| handle-push-message | have | S | POST | W | mobile | stub |
| set-push-device-token | have | S | POST | W | mobile | stub |
| set-gui-visible | have | S | POST | none | GUI | reference Linux no-op; validates JSON |
| pins | have | L | GET POST | R, W for POST | GUI | per-profile favorites |
| prefs/service-clients | have | L | GET POST | R, W for POST | GUI | per-profile desktop service preferences |
| routecheck | have | L | POST | none | routecheck | Latest report, or refresh with `probe=true` and optional `timeout`. |
| goroutines | n/a | S | any | W | debug daemon-goroutines | No Go stacks in the native process. Returns 501 after the reference permission check. |
| pprof | n/a | S | any | W | debug flags | No Go profiles. Returns the reference's unavailable-platform 503. |
| debug | have | M | POST | W | debug (action table) | includes [typed IPN notification injection](diagnostics.md#ipn-notifications) |
| component-debug-logging | have | S | any | W | debug component-logs | persisted expiry and timed disable |
| dev-set-state-store | have | S | POST | W | debug dev-store-set | |
| debug-rotate-disco-key | have | S | POST | W | debug rotate-disco-key | |
| debug-bus-events | n/a | S | GET | W | debug daemon-bus-events | No Go event bus. Returns the reference's 204 for an absent bus. |
| debug-bus-graph | n/a | S | GET | none | debug daemon-bus-graph | No Go event bus. Returns the reference's 412 for an absent bus. |
| debug-bus-queues | n/a | S | GET | none | debug daemon-bus-queues | No Go event bus. Returns the reference's 412 for an absent bus. |
| debug-derp-region | partial | M | POST | W | debug derp | DNS and TLS errors compared in `debug-core`; see [remaining limits](diagnostics.md#debug-commands-and-diagnostics) |
| debug-dial-types | have | M | POST | W | debug dial-types | |
| debug-log | have | S | POST | W | none | [Log injection](logtail.md#debug-log) |
| debug-packet-filter-matches | have | S | any | W | none | filter is built |
| debug-packet-filter-rules | have | S | any | W | none | filter is built |
| debug-peer-endpoint-changes | have | S | any | R | debug peer-endpoint-changes | |
| debug-optional-features | have | S | any | none | tests | |
| debug-portmap | have | M | any | W | debug portmap | each admitted request has its own mapper; protocol mapping and HTTP trace compared in `debug-portmap` |
| debug-capture | have | M | POST | W | debug capture | [pcap stream](diagnostics.md#packet-capture) |
| debug-rejects | have | M | GET | R | none | [Connection rejects](diagnostics.md#connection-rejects) |
| conn25/state | have | S | GET | R | none | unconfigured state, scenario appc |
| appc-route-info | have | S | GET | none | appc-routes | persisted route info, scenario appc |
| serve-config | have | L | GET POST | R, W for POST | serve, funnel | config, ETags, persistence, foreground sessions and every listener; see [Serve and Funnel](serve.md#serve-and-funnel) |
| query-feature | have | S | POST | R | serve, funnel | authenticated feature query to control |
| cert/ | have | L | GET | W or cert | cert | see [ACME and cert](serve.md#acme-and-cert) |
| set-dns | have | M | POST | W | cert | see [ACME and cert](serve.md#acme-and-cert) |
| file-put/ | have | L | PUT POST | W | file cp | streamed PUT and multipart POST with checksum resume and outgoing IPN progress. Bounds: a 256 KiB manifest index per request, 1,024 finished transfers in history, 28 KiB of them per notification. See [multipart and history bounds](peerapi.md#taildrop). |
| files/ | have | M | GET DELETE | W | file get | streamed inbox, wait and downloads, receive completion and FilesWaiting on the IPN bus. Up to 32 simultaneous long polls across users, with HTTP 503 when full. |
| file-targets | have | S | GET | R | file cp | full Node JSON, streamed one target at a time |
| drive/fileserver-address | have | S | PUT | none | GUI | Accepts 201 on Linux, where access uses per-user children |
| drive/shares | have | M | GET PUT POST DELETE | `drive:share` | drive | Sorted per-profile shares, with the owner taken from socket credentials. Edits replace per-user servers and changed lists reach the IPN bus. |
| tka/status, log | have | M | GET | R | lock status, lock log | MarshalIndent JSON streamed as it is written; see [Tailnet Lock](tailnet-lock.md#tailnet-lock) |
| tka/init, modify, sign, disable, local-disable, wrap-preauth-key | have | L | POST | W | lock | see [Tailnet Lock](tailnet-lock.md#tailnet-lock) |
| tka/generate-recovery-aum, cosign-recovery-aum, submit-recovery-aum, affected-sigs | have | M | POST | W | lock revoke-keys | see [Tailnet Lock](tailnet-lock.md#tailnet-lock) |
| tka/verify-deeplink | have | S | POST | R | GUI | see [Tailnet Lock](tailnet-lock.md#tailnet-lock) |
| logtap | have | M | GET | W | debug daemon-logs | see [Logtail](logtail.md#logtail) |
| debug-peer-relay-sessions | have | S | GET | none | debug peer-relay-sessions | see [Peer relay](relay.md#peer-relay) |
| update/install | n/a | S | POST | W | GUI | Accepts the request with 202, then records failure because binary replacement is disabled. |
| update/progress | n/a | S | GET | none | GUI | Returns the reference's empty array before a request and reports the install refusal afterward. |

- `profiles/` needs write even for GET. `dns-osconfig` and `dns-query` need write. `ping`,
  `dial`, `derpmap`, `services`, `set-gui-visible`, `update/check` need nothing.
- Unverified: the permission of `tka/log` and `tka/affected-sigs` (no check found by grep).

### Desktop profile settings

`profile-client-prefs` compares both endpoints before login, after updates,
after a restart and across a profile switch. It also checks externally replaced
store files, large documents and the local offset in `LastUsed`.
`localapi-head` and `localapi-permissions` cover HEAD and unprivileged access.

The daemon opens the active profile's `profile-data/<id>/` stores and caches
their values until the profile changes. It uses `--statedir` or derives the root
from an absolute `--state` path under a directory named `tailscale`, ignoring
case. Without either, the stores live in memory for that profile activation.

Subscale caps each decoded store document at 256 KiB (`IPN_PROFILE_DATA_MAX`).
The LocalAPI POST body cap is 257 KiB to allow for the request fields around the
document.

# 3. `debug?action=` actions (POST, W)

The `debug` endpoint accepts POST and implements the v1.104.7 action table below.
`debug-core` compares missing and unknown actions, the signed JSON region value and
its type errors for `force-prefer-derp`, and the actions used by the CLI.

| action | st | sz | used by |
| --- | --- | --- | --- |
| rebind, restun | have | S | debug rebind, restun |
| derp-set-homeless, derp-unset-homeless | have | S | debug derp-set-on-demand, derp-unset-on-demand |
| break-tcp-conns, break-derp-conns | have | S | debug break-* |
| force-netmap-update, pick-new-derp, force-prefer-derp | have | S | debug |
| control-knobs, statedir, current-netmap | have | S | debug control-knobs, statedir, netmap |
| rotate-disco-key, peer-disco-keys | have | S | debug rotate-disco-key, tests |
| notify | have | S | [typed IPN notifications](diagnostics.md#ipn-notifications), with per-watcher subscription filtering |
| clear-netmap-cache | have | S | debug clear-netmap-cache |
| peer-relay-servers | have | S | debug peer-relay-servers, `peer-relay-diagnostics` |

# Identity and information endpoints

The `whois-wait` scenario compares all 16 combinations of `ref`, `ours`,
`ref-cli/ours-daemon` and `ours-cli/ref-daemon` across its two nodes. It retains
the response body as text, including indentation, field order and final newlines.
Only runtime keys, times, paths and allocated DERP/STUN ports are normalized.
Control injects the same Node metadata into every implementation so no Hostinfo
fields need to be discarded.

Coverage includes fresh and stopped backends, an absent daemon socket, unknown
peers and users, bad IDs and addresses, tagged and untagged identity, tailnet
display names, IPv4/IPv6 and node-key queries, protocol flags, capability values,
service/destination capability queries, empty and populated services, UTF-8 table padding, GUI body
validation and wait success/timeouts. All ten endpoints also join
`localapi-permissions` and `localapi-head`.

Full-node replies retain non-routing metadata in the existing bounded arena.
One parser scratch buffer holds at most 65536 bytes of metadata at a time; an
oversized value rejects the transaction without publishing it. The scratch
buffer stays untouched until used. Replacing self does not clone the discarded
Hostinfo, so the existing 128 KiB control test arena still holds a 1,000-route
replacement. Routing fields are serialized from current typed values so peer patches remain visible. DERP
maps use the existing pull stream, one region per piece. The CLI's interface
check uses the shared bounded rtnetlink dump.
