# c2n

`MapResponse.PingRequest` is answered as `controlclient.Direct.answerPing`: once per new URL,
in KeepAlive responses too. `Types=""` sends HEAD; `c2n` serves the payload's HTTP request
through the handler table and POSTs the recorder-encoded response; `TSMP`, `disco`, `ICMP` and
`peerapi` (comma-separated, run together) POST `tailcfg.PingResponse` JSON. Proof: scenario
`c2n` (ref,ref / ref,ours / ours,ref / ours,ours PASS) and op `c2n_request` (Go's
`http.ReadRequest`, `handleC2N`, httprec and `Response.Write` against ours; 10,000 cases).
With `URLIsNoise=false`, HEAD and pinger replies use ordinary HTTP(S) and verified TLS, with
a 15 s deadline across redirects. Both clients route c2n over Noise regardless of
`URLIsNoise`.

Handlers: `/echo` (Go's `DetectContentType` on the body), `GET /tls-cert-status` (acme: reports
`Valid` and validity dates for a usable cached pair, `Expired` for a pair that fails validation,
and `Missing` for an absent cert or key; without acme `{"Missing":true}`), `GET /vip-services` (serve),
`POST /wol` (wakeonlan), `/ssh/usernames` (ssh), `POST /netfilter-kind`
(osrouter), `GET /update` and `POST /update` (clientupdate),
and with debug `/debug/prefs`, `/debug/health`, `/debug/metrics`, `/debug/netmap`,
`/debug/component-logging`, `POST /sockstats`, `/debug/goroutines`, `/debug/pprof/heap`,
`/debug/pprof/allocs`, `/debug/logheap`, with tailnet lock `/debug/tka/log`, and with
connreject `GET /debug/rejects`. The `appc` scenario covers `GET /appconnector/routes`
(appconnectors) and `GET /conn25/state` (conn25, unconfigured state). A wrong method gets 405 only on paths in
`c2nHandlerPaths`, which `c2n.go` snapshots before `cert.go` and feature packages register:
`/tls-cert-status`, `/vip-services`, `/wol`, `/ssh/usernames`, `/debug/rejects` and the app connector paths answer a wrong method with
400 "unknown c2n path".

GET `/debug/netmap` streams `C2NDebugNetmapResponse.current`. POST accepts a full
`candidate` MapResponse and an `omitFields` list, which zeroes the named fields in both
maps. The candidate stays private to the reply. The scenario covers ordinary HEAD and POST
ping replies, netmap GET and POST, a large candidate with legacy Health and string-ordered
user IDs, and expired and usable RSA certificate pairs.
It also compares the client metric series and `POST /wol` responses for an empty form,
an invalid MAC and repeated MAC fields across a URL-encoded body and query.

Differences, by design or pending:
- The ordinary ping client uses HTTP/1.1, including a configured [environment proxy](outbound-proxy.md).
  It keeps one of the four DNS slots free by limiting itself to three concurrent replies.
- The decoded `Payload` limit is 9 KiB except for `POST /debug/netmap`, which can use
  up to `NETMAP_C2N_REQUEST_MAX` (one quarter of the netmap store), subject to space in
  the staging bank. Requests that exceed their limit get 413. The reference has no
  comparable limit.
- A buffered response body above 192 KiB (16 KiB in builds omitting `connreject`) becomes
  500 "c2n response too large". One c2n reply is in flight at a time. PingRequests are handed on in arrival order,
  and up to `CONTROL_PING_QUEUE` (4) wait, a c2n one until the previous c2n reply has posted;
  a fifth waiting is dropped with a log line (`unit_control_ping`). Two pinger PingRequests run
  at once, each posting to its own URL (`unit_ipn_ping`), and a third is dropped with a log
  line until one finishes or passes doPingerPing's 10 s timeout.
- A netmap reply uses a 2 KiB output buffer and ends early if a live map commit
  moves its records. Candidate conversion waits for the live parser to finish its
  current response before using the same parser and bounds.
- `/debug/goroutines`, `/debug/pprof/heap`, `/debug/pprof/allocs` and `/debug/logheap`
  return 200 on the reference. The first is a plain-text stack dump and the others
  contain gzip-compressed pprof data. The `c2n` scenario checks those formats and
  verifies the native daemon's 501 "feature not included in this build" replies.
- `GET /update` reports Linux tarball fallback support, the enabled preference and
  `Started:false`. `POST /update` reports `not enabled` unless enabled, when it
  returns `not supported` because the native binary cannot be replaced.
- `/debug/health` returns the same Warnable state as the IPN bus, including `BrokenSince` and
  ETags. A healthy state is `{"Warnings":null}`.
- `/debug/component-logging` reports what LocalAPI's component-debug-logging reports.
- `/sockstats` is 500 "no sockstatLogger", what the reference answers without a log policy.
  Logtail owns the logger and the `POST /logtail/flush` route.
- The router profile omits `c2n` (`/echo` too) but still answers non-c2n PingRequests; its
  `c2n` omit scenario runs against the reference built with the router's tags.

TSMP pongs carry the PeerAPI port of the address pinged (`engine_cb.peerapi_port`), and a
`peerapi` ping (LocalAPI or PingRequest) sends `HEAD /` to the peer's PeerAPI when
`peerapiclient` is built, as `LocalBackend.pingPeerAPI`, reporting `PeerAPIURL`. The ping
scenarios keep the port in `pong from` lines; `c2n` records PeerAPIPort and the
peerapi rows. Transport failures use our own error text, not Go's dial errors.

## Device posture and remote configuration

| Handler | Status | Tag | Note |
| --- | --- | --- | --- |
| `GET /posture/identity` | have | `posture` | Product, baseboard and chassis SMBIOS serials. With `hwaddrs=true`, also returns sorted, deduplicated hardware addresses of non-loopback interfaces. |
| `/remoteapi/localapi/*` | have | `remoteconfig` | Forwards to the LocalAPI with full read and write permission when the local `RemoteConfig` pref is on. |

Posture collection follows `PostureChecking` policy (`always` or `never`) and otherwise
uses the local `--report-posture` preference (`--posture-checking` is an alias).
Disabled collection returns `{"PostureDisabled":true}`. Failure to read or decode the
SMBIOS tables raises `posture-checking-serial-collection-failed`. A successful read clears
the warning. The DMI table is bounded at 64 KiB and hardware addresses at 64 distinct values.

Remote configuration uses the same routes and host and browser checks as LocalAPI.
Control sees `Hostinfo.RemoteConfig` when the feature is compiled in and enabled locally.
The c2n request limit applies and the encoded reply is bounded at 4 MiB. The router omits
the transport through `c2n`, which also omits `remoteconfig`.

The `c2n` scenario bind-mounts synthetic SMBIOS tables into the daemon's mount namespace,
sets a deterministic interface address, compares posture with the preference on and off,
checks that a corrupt table raises a warning and a successful read clears it, and reads and
edits preferences over remote LocalAPI. It also checks the opt-in flag in control's Hostinfo.
