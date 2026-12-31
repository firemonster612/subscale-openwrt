# Serve and Funnel

## Configuration

The config codec implements every v1.104.7 ServeConfig, ServiceConfig,
TCPPortHandler, WebServerConfig and HTTPHandler field. Canonical output follows
Go struct field order and sorted map keys, keeps pointer nulls and the distinct
null/empty Handlers maps, drops omitempty fields and ignores ETag. ProxyProtocol zero, including JSON -0,
is omitted. Text and
capabilities retain embedded NUL bytes. The ETag hashes these exact compact bytes.
The unconfigured daemon returns `null`; POST `null` sets `{}`, as the reference does.

GET/POST serve-config enforce read/write permissions and If-Match, store canonical
JSON under `_serve/<current-profile-ID>` through the existing base64 state store,
and apply the reference's listener/service conflict diagnostics, shields-up and
locked-config rules. Path and unix handlers require root or sudo authorization;
the sudo check has the reference's three-second deadline and runs asynchronously.
It uses libc posix_spawnp with three fixed file actions, freed before waiting.
Targets referring to the daemon's own socket, including aliases to its inode,
are rejected. Config updates refresh IngressEnabled, WireIngress and ServicesHash.

IPN bus initial-state notifications carry 16-character hexadecimal SessionIDs.
Foreground configs survive only while their watcher is live. Disconnect deletes
and persists their removal, replacing a foreground config closes its watch cleanly,
and reload drops inactive sessions from the live config. The reference sends no
dedicated ServeConfig notification; this implementation adds none.

All serve model/backend/LocalAPI sources are removed through tools/featurefiles.txt. The
serve-config route is absent with serve omitted, and the header supplies no-op
session hooks. The pinned reference needs `ts_omit_acme` together with
`ts_omit_serve`, because ACME refresh references LocalBackend.ServeConfig.
`make check` includes the serve/acme omission comparison.

Serve speaks HTTP/1.1 and negotiates HTTP/2 over HTTPS. It caps connections and
HTTP/2 exchanges at 48 across node and VIP Serve,
and logs once when the pool fills. It caps headers at 8192 bytes, incomplete heads
at 30 seconds and keep-alive idle time at 120 seconds. The reference has unbounded
connections and no such timeouts. Config bounds are 4096 JSON bytes, 1024 bytes
per string, 255 bytes per map key, 128 TCP entries per map, 8 Web entries, 32 handlers per
Web entry, 8 AllowFunnel entries, 4 foreground entries per config, 8 services and
16 accepted capabilities per handler. Foreground nesting is capped at four.
Exceeding a bound returns HTTP 400. The CLI rejects an import with more than 128 TCP
ports per service before changing its config or advertisements. The bus registry is bounded
at eight watches, matching LocalAPI's connection table. No heap storage was added to the model.

`serve-config` oracle passes 3000 cases on each of seeds 1, 2 and 3, comparing
parse/Marshal bytes and SHA-256 ETags against the actual pinned Go ipn types.

## CLI

The CLI dispatches serve/funnel, status, reset, drain, clear, advertise,
get-config and set-config through CLI_COMMANDS and the existing flag accessors.
Targets cover ports, partial/full URLs, unix sockets, files, directories and text;
HTTP, HTTPS, raw TCP, TLS-terminated TCP and PROXY v1/v2 edit ServeConfig.
Background edits retain unrelated config and use the fetched config's ETag.
Foreground edits hold an initial-state bus session and closing the CLI on Ctrl-C
removes its Foreground entry. Legacy invocations print the pinned migration hints.
On a malformed target the CLI's error is cut at its 2,048-byte error record, where the
reference prints the whole diagnostic, which a long bracketed host can make longer.

The serve-cli scenario compares stdout, stderr, exit codes, serve-config GET and
AdvertiseServices through the selected CLI/daemon pairing. It covers default and
explicit ports, mounts and replacement, off, status, reset, target validation,
Funnel toggling, service advertisement, versioned/legacy JSON services files,
port ranges, TUN config and foreground Ctrl-C cleanup. It passes reference/reference,
C/C and both cross-driving pairings.

set-config decodes the whole services file before it reads or changes the daemon's config, as
conffile.LoadServicesConfig does: member types, unknown members, per-service versions, service
names, endpoint sources and targets, port range sizes, overlaps and TUN mixing, with the
reference's messages. HuJSON syntax errors include the line and byte column. Duplicate object
members are rejected before applying either file format, and type diagnostics include JSON
pointer paths. get-config validates and canonicalizes TCP and proxy host/port targets, including
the decimal destination port, before exporting. The reference's JSON decoder words its errors "cannot" or "unable to",
picked at random per process; ours always say "cannot", and the serve-cli scenario reads both as
one. A null service or null endpoint target, which the reference dereferences, fails as a
missing or wrongly typed value. The CLI reads up to 64 KiB per file, including formatting and
comments. Legacy JSON and the resulting ServeConfig still have a 4 KiB limit. CLI diagnostics
are limited to 2,047 bytes and decoder nesting to 64 levels.

POST query-feature reads the feature from the form, sends it and the current netmap's node key
over the authenticated Noise session, and relays control's status and body. It can run while
map polling is paused. It shares the 4 KiB control RPC buffers, with up to 10 seconds to
start the request and 30 seconds for a reply. The CLI skips the query when
the required caps are already present, prints the response's instructions and URL, and
waits for the IPN bus to report the required caps when control asks it to wait. The
`serve-feature` scenario compares the direct API, the nonwaiting Serve flow and the
waiting Funnel flow, including the resulting ServeConfig.

Versioned TLS-terminated TCP destinations follow the reference's validation.

## VIP services

`serve --service` requires a tagged node. Its confirmation shows the service's approved
addresses from status, or the instructions for pending approval. `serve status` lists
services by name and their TCP forwards by numeric port. Advertise and drain change
whether a service is active. Clear removes its config and advertisement, and reset
removes all serve config while keeping advertisement preferences.

The daemon reports the sorted union of configured and advertised services to control
through c2n `GET /vip-services`. Consecutive TCP ports become ranges, and TUN mode
advertises `*`. The SHA-256 of the compact list with its final newline is the
`ServicesHash` sent by c2n and Hostinfo. `serve-vip` compares both and the CLI output
through approval, advertise, drain, clear and reset.

The `service-host` capability supplies local VIPs. Filtered lwIP listeners dispatch
TCP and HTTP by the destination VIP and port in both networking modes. The HTTP
handler uses the service's MagicDNS name even when the request Host differs. Unserved
VIP ports never reach unrelated loopback listeners. `serve-vip-traffic` and
`us-serve-vip-traffic` compare TCP echo, HTTP routing, IPv4 and IPv6, unserved ports
and per-service byte counters. The TUN scenario also checks local-origin TCP to
active services.

The daemon registers up to 192 assigned VIP addresses in lwIP and installs routes for
the same addresses. It registers configured services first and logs once if it has
to drop an address. The reference registers every assignment. Up to 2,048 listeners
cover 128 ports per address for eight dual-stack configured services. VIP and node
Serve share the 48-connection admission pool. The daemon reserves 64 per-service metric
series, logs once if a new series cannot fit, and drops a series when its service leaves
the config. The reference keeps each name's counters until shutdown. The VIP list buffer
is sized from the ServeConfig and AdvertiseServices bounds.

VIP HTTPS selects the service's Web entry by its MagicDNS name and port,
then requests a certificate for the client's SNI through the same ACME
authorization as node Serve. An alternate authorized SNI gets its own certificate
and the same service handlers. Missing SNI and failed certificate lookup end
the handshake with a TLS internal-error alert. TLS-terminated TCP presents the
certificate for the configured TerminateTLS name and forwards plaintext to the
backend. PROXY headers name the node's own Tailscale IP in the client's address
family and the backend port. Both service HTTPS hosts and TerminateTLS names join
the startup and hourly refresh pass.

VIP certificates use the existing Serve and ACME limits. At most `SERVE_CONNS`
(48) inbound SSL objects each hold one certificate chain and key. ACME has
one disk-read scratch pair and one issuance pair shared across all names.

`serve-vip-tls` and `us-serve-vip-tls` compare concurrent cold handshakes with
distinct certificate names, trusted alternate SNI, TLS 1.2 and 1.3 session reuse
attempts with a different SNI, unknown and missing SNI, HTTP errors, TLS-terminated
echo with PROXY headers, plain and JSON status, and startup certificate reissuance.
`serve-vip-tun` compares peer TCP and UDP reaching host sockets bound to the
IPv4 and IPv6 VIPs in TUN mode.

## TCP forwarding

Plain TCPForward listens through conn on self's Tailscale addresses. Peer traffic
uses filtered lwIP listeners in both networking modes; TUN adds kernel listeners for
local-origin traffic. Configuration, foreground lifetime and every netmap reconcile
listeners through `conn_listen_self`. Targets use the host's system networking,
including asynchronous hostname resolution, numeric IPv4/IPv6 and Unix sockets.
PROXY v1/v2 headers match the pinned encoder, and the backend Whois query returns
404 as in the reference's explicitly unimplemented proxy identity registration.

`serve-tcp` and `us-serve-tcp` pass reference/reference, C/reference, reference/C and
C/C. They cover both IP families, Unix targets, PROXY headers with original addresses
and backend ports, ACL denial, TUN local-origin traffic, failed backends, target edits,
mode-specific port retirement and foreground lifetime. Sixteen connections transfer
8 MiB per family under the RSS ceiling. The scenario checks echo on 48 simultaneous
connections and checks that the C daemon resets the 49th. `unit_serve` also exercises seeded full-set
listener replacements and self address retirement. The new `proxy-protocol` oracle
compares 1000 generated v1/v2 frames with the pinned Go library.

## HTTP reverse proxies

Plain HTTP Web ports use the existing filtered conn listeners and lwIP interception
in both networking modes. The request host is qualified with the MagicDNS suffix, and
mount selection follows the pinned exact-match/cleaned-ancestor walk. Proxy requests strip
the selected mount and join the target path/query, retain the incoming Host, remove hop
headers and forged identity/forwarding headers, and add the authenticated peer's user
headers. Tagged peers receive no user identity. Non-ASCII names use RFC 2047 Q encoding.
We also strip underscore variants of the four reserved user identity fields that the
reference forwards, because CGI and WSGI backends can map both spellings to one key.
On non-HEAD requests without `Accept-Encoding` or `Range`, the reference requests and
decodes gzip automatically, and our backend sees no `Accept-Encoding` with the client
receiving the same uncompressed body bytes when the backend offers the same representation.
Redirect handlers implement status prefixes, placeholders, relative paths and HTML escaping.
A configured 304 retains Location and omits the body, Content-Length and Content-Type.
Ordinary HTTP proxying to Unix sockets remains a parity gap.

Request and response heads are bounded at 8192 bytes. One shared 48-stream admission
counter covers TCP and HTTP. Body framing is parsed before relay, with two 2048-byte
buffers providing backpressure. Fixed-length and chunked messages, trailers, persistent
client connections, HEAD, informational responses and validated upgrades are supported.
A validated 101 hands the buffered bytes to conn_splice for WebSocket traffic. Backend
dials have a 10-second total deadline. The backend has 30 seconds from the end of the
outbound request head to send a complete final response head, even during an upload.
Incomplete client heads close after 30 seconds and idle connections after 120 seconds.
These limits deliberately differ from the
uncapped reference. Oversize client heads get 431, backend heads get 502, failed dials
get an empty 502, and unmatched paths get Go's 404 body. Backend connections are closed
after each response rather than pooled; EOF-delimited responses close the client.

`serve-http` and `us-serve-http` pass all reference/ours daemon pairings. Their Python
backend checks mounts, fixed queries, escaped paths, original Host, exact user identity,
forgery removal, nominated hop headers, encoded mount rejection, redirects, 6 KiB header lines, HEAD, persistent
requests, 404, backend-down 502, chunked responses/trailers, sixteen concurrent chunked
uploads transferring 8 MiB, WebSocket frames, 431/502 head caps and the 30-second deadline.
The caps/deadline assertions explicitly check the different reference behavior.

One HTTP date module, `proto/http_date`, formats IMF-fixdate and parses the three forms
Go's `http.ParseTime` accepts (IMF-fixdate, RFC 850, asctime). The serve file validators
and `Retry-After` share it. The reference parses `Retry-After` with `strconv.Atoi`, then
`http.ParseTime`, in both the control client (`controlclient/direct.go`) and ACME
(`tempfork/acme/http.go`), so `http_retry_after` accepts all three date forms. `unit_http_date` covers each form. The `http_date` oracle
checks acceptance and Unix seconds against `http.ParseTime`. It allows acceptance
differences for malformed dates and checks the time whenever both parsers accept.

Every response the server makes itself (errors, Text, redirects, the file server's 301,
412, 416, 304, file and listing heads) goes through `serve_http_respond`. It adds
Content-Length or chunked framing, Date, and `Connection: close` when the connection will
close; drops the body for HEAD and the bodiless statuses (1xx, 204, 304); and drops
Content-Type from a 304, as Go's server does. One close rule applies to all of them: close
when the request asked for it, or when the upload is unfinished or parsed but not yet
written (`!done[0] || valid[0]`). Local responses start
a 120 s write-idle deadline, refreshed on each successful write through the same code
as the proxy relay. The request-head deadline is 30 s. Tailscale's `http.Server` leaves
`ReadHeaderTimeout`, `WriteTimeout`, and `IdleTimeout` unset. The file server's 301, 412
and 416 carry Date, plus `Connection: close` when closing. A file head that does not fit
the buffer is a 500, not an empty response.

## Files, text and TLS

Path handlers stream regular files in 2048-byte reads. They implement HEAD,
prefix/open/suffix ranges, multipart 206, 416, If-Range, If-Modified-Since,
If-Unmodified-Since, If-Match and If-None-Match. Date validators accept
IMF-fixdate, RFC 850 and asctime. The reference does not generate
ETags. Directory handlers serve index.html or Go's sorted, escaped HTML listing.
Listings honor only If-Modified-Since and use chunked HTTP/1.1 output when large.
Text responses retain their literal UTF-8 bytes. Redirects use the HTTP proxies'
reference-compatible implementation.
MIME types use Go's built-in extensions and the host MIME databases, then the
512-byte Go sniffer shared with c2n.

Directory entries are scanned through a fixed getdents buffer. Each streamed
piece reads the directory once and keeps the names that sort first after the
last row sent, up to 128 names in 2 KiB, so the output stays fully sorted while
N short names take about N / 128 scans instead of N. There is no total entry cap. Listings
up to 2048 rendered bytes take their Content-Length from those same buffered
bytes. Larger listings stream with chunk framing, including when a directory
grows during rendering. openat2 confines all derived paths to
the configured directory with RESOLVE_BENEATH and RESOLVE_NO_MAGICLINKS. Unlike
the reference's http.Dir, symlinks cannot escape that directory. The scenario
checks this required security difference and a nested index link whose target
stays within the served root. Multipart ranges retain request order, including
overlaps. As in Go, ranges whose combined bytes exceed the file size get a
full 200 response. To bound per-connection memory, Subscale ignores Range above
16 comma-delimited entries, while Go 1.27.4 ignores it above 200.

HTTPS and TerminateTLS use one process-wide OpenSSL server context. Proxy TLS
uses one process-wide client context and the existing X.509 verifier. Both skip
OpenSSL config loading, share proto/tls's Go cipher list, require TLS 1.2 or later,
disable renegotiation/compression/session caches and release idle record buffers.
The reference issues tickets, but each Serve connection has its own TLS
configuration and ticket keys. Go TLS 1.3 can skip certificate selection when a
shared configuration allows resumption. Subscale shares its server context and
disables session tickets in TLS 1.2 and 1.3 so each handshake checks the current
configuration and certificate authorization.
HTTPS offers `h2` then `http/1.1` for node and VIP listeners. TerminateTLS offers
no ALPN. Node HTTPS requires an
exact configured SNI host:port and routes by SNI even when Host differs. TCP TLS
uses the configured certificate name regardless of the client's SNI, like Go.
Certificate selection pauses the nonblocking handshake for the cancellable ACME
lookup, including missing and expired certificates. PEM/key/chain ownership
remains with each SSL. Refresh runs at startup and hourly from the start of a pass.
It logs failed lookups as `cert refresh: <name>: <error>`. Health
reports the reference's pending-certificate message during uncached issuance.

The 48 admitted Serve connections bound SSL ownership to 96 objects, including
TLS backends. Direct conn BIOs add no wire buffers or transport allocation.
OpenSSL owns its bounded TLS record storage; certificate messages retain
TLS_BUFFER_SIZE and X509_MAX_CHAIN limits. Certificate lookup has a 60-second
deadline; HTTPS handshakes have a 60-second admission deadline before the existing
30-second HTTP head and 120-second idle deadlines. ACME has 24 fixed waiters shared
by TLS requests, LocalAPI and refresh.

HTTP/2 requests share the HTTP/1.1 routing, handlers and proxy header rewriting.
The proxy streams bodies to and from HTTP/1.1 backends and preserves response
trailers up to 8 KiB in all. Interim responses such as `103 Early Hints` keep their
fields, as Go's ReverseProxy forwards them. Upload trailer values do not reach the
HTTP/1.1 backend, as in the reference. Backend connection errors return 502, and a
failed body after the response head resets its stream. A request is dispatched only
after the rest of its receive batch, so a reset read with it cancels it before any
backend work. Over TLS 1.2, a cipher suite RFC 9113 prohibits gets Go's
`INADEQUATE_SECURITY` GOAWAY instead of SETTINGS.

For HTTP/2 requests with `application/grpc`, `application/grpc+…`, or
`application/grpc;…` content types and an `http://` target, Serve uses HTTP/2
prior knowledge to the backend. It streams in both directions and forwards response
trailers, including gRPC status. The CLI rejects explicit `h2c://` targets.
For a Unix socket target we copy the reference's TCP dial to `localhost:80` because
Go 1.27.4's HTTP transport only calls the `DialTLSContext` hook set in
[`serve.go:1107`](https://github.com/tailscale/tailscale/blob/v1.104.7/ipn/ipnlocal/serve.go#L1107)
for HTTPS URLs.

Both `https://` and `https+insecure://` backend connections offer `h2` then
`http/1.1` through ALPN. A backend that selects `h2` gets a pooled HTTP/2
session shared across HTTP/1 and HTTP/2 front requests. Otherwise the proxy
uses HTTP/1.1. The `serve-backend-tls` scenario exercises all four protocol
pairings with streamed uploads and downloads, early hints and trailers.

The firmware's libnghttp2 handles framing, HPACK and flow control. It links only
when Serve is built. Serve admits eight HTTP/2 sessions with up to 16 streams each,
subject to the shared 48-slot limit. Each session has an arena of about 211 KiB,
sized from the bounds below, that becomes resident as used; a session that runs out
fails closed. Every received frame, CONTINUATION included, is limited to 16 KiB
(`FRAME_SIZE_ERROR`), and decoded header lists to 8 KiB including HTTP/2's 32-byte
charge per field. While decoding, nghttp2 gets no block larger than a Huffman string
of 8 KiB needs, which closes the session on a longer string as Go's decoder refuses
it. More than 32 queued SETTINGS or PING acknowledgements close the session as a
flood. The connection receive window is 65,535 bytes and the stream window is 4 KiB.
Each stream buffers 4 KiB of upload; a download is sent from the exchange's own relay
buffer. Before the client acknowledges the 4 KiB window it may send 65,535 bytes;
what a stream cannot hold waits in a 64 KiB session buffer, mapped only while it holds
data, so a stalled upload does
not stop the session. A request that cannot take a slot gets `REFUSED_STREAM`; one
that exceeds the header limit gets `ENHANCE_YOUR_CALM`. Go defaults to 250 streams,
1 MiB receive windows and a larger header limit.

An active h2c exchange uses one backend session with the same bounded arena and
header and frame limits. The backend socket buffer holds DATA until the client
session takes it. Uploads flow from the client session directly into nghttp2's
outgoing frames.

The HTTPS scenarios compare HTTP/2 proxy headers, large uploads and downloads,
trailers including a 1.5 KiB one, 12 concurrent requests, 103 Early Hints, the TLS 1.2
cipher refusal and a 502. The VIP TLS scenarios also check HTTP/2 routing by service
name with an unrelated Host. `serve-grpc` compares unary and bidirectional calls,
trailers, and the Unix target fallback across all CLI and daemon pairings.
The HTTP/2 wire unit checks fragmented headers and
continuation, stream refusal and reuse after a reset, a reset in the same batch as
its request, a stalled upload before the SETTINGS acknowledgement, oversized frame
and HPACK string errors, and a connection-level frame size error.

`serve-files`, `serve-https`, `serve-tls-tcp` and their explicitly registered
userspace variants pass all four daemon pairings. Files cover exact listing
bytes, index, MIME/sniff, safe/escaping symlinks, traversal, HEAD, Range and
conditional requests. TLS uses the pinned fake ACME server, validates its chain,
checks HTTPS through plain and TLS backends, TLS 1.2/1.3, unknown/absent SNI,
TerminateTLS echo and replacement of an expired disk certificate. The file unit
proves bounded 32 KiB streaming and framing at the HTTP seam.

## Funnel ingress

PeerAPI `POST /v0/ingress` follows `handleServeIngress` in order: the peer's
`https://tailscale.com/cap/ingress` grant toward self (403 "denied; no ingress
cap"), POST only (405), then `Tailscale-Ingress-Src` as `netip.ParseAddrPort` and
`Tailscale-Ingress-Target` as `net.SplitHostPort` (400 with the reference's four
messages). `serve_ingress` then needs an exact true `AllowFunnel[target]` in the
background config or any foreground session (`HasFunnelForTarget`) and a handler
on the target's port (`FindTCP`); otherwise 403 "denied". On success the daemon
writes `HTTP/1.1 101 Switching Protocols`, and `conn_move` hands the PeerAPI
stream, kernel or lwIP, to serve's HTTPS, HTTP or TCPForward pool as if it had
been accepted on that port. The client address is the ingress source: proxies set
`X-Forwarded-For` from it and `Tailscale-Funnel-Request: ?1`, and send no
identity or app-capability headers; PROXY headers use it as the source and the
self address of its family as the destination.

The daemon checks no node attributes, as in the reference. The CLI gates Funnel
on the `funnel` attribute and on 443 in `funnel-ports`. Hostinfo
`IngressEnabled` is set while any AllowFunnel entry is true and `WireIngress`
while entries exist but none is true; the daemon sends Hostinfo only when
either changes, as `maybeSentHostinfoIfChangedLocked` does. The CLI wraps
every serve-config write failure as `sending serve config: ...`, as
`local.Client.SetServeConfig` does.

Deliberate differences: an ingress stream counts against the 48 Serve
connections, and over the cap it gets 403 "denied" instead of a stream. Funnel
streams hold at most 24 of the 48, and one source (an IPv4 address or IPv6 /64
from `Tailscale-Ingress-Src`) at most 8, HTTP/2 streams included. A newcomer
that finds Funnel's share or the pool full closes the oldest connection still
in its TLS handshake, waiting for a request head, or idle on HTTP/2 with no
stream; with none to close it is refused. The reference has no such limits. Bytes an
ingress peer sends after the POST head and before the 101 are dropped, as the
reference drops what its Hijack bufio reader buffered; real relays and
`dialIngressConn` wait for the 101. The test-only `TS_ALLOW_SELF_INGRESS` knob is
not implemented, since our PeerAPI only accepts peers. Without serve the route is
absent and returns 404 "unsupported peerapi path".

Proof: `funnel` and `us-funnel` pass ref,ref, ours,ref, ref,ours and ours,ours.
Node0 relays as the ingress peer with testcontrol's default ingress grant;
node1 registers with only `https` because testcontrol copies registration caps
into the `Capabilities` list, which `SetNodeCapMap` cannot remove. Each stage
sets node1's caps: missing `funnel` attribute, `funnel-ports` without 443, then
443,8443,10000. The scenario covers HTTPS through 443 with the fake-CA chain
over both PeerAPI addresses and IPv4/IPv6 sources, TCPForward on 10000, a served
port without Funnel, unserved ports, another host, every 400/405 path, AllowFunnel
removed, an AllowFunnel entry of false, shields-up, and the Hostinfo fields at
control after each step. The narrowest harness extension is a 404
`/machine/feature/query` route in the existing testcontrol lifecycle overlay, so
the reference CLI takes its `CheckFunnelAccess` fallback instead of panicking
testcontrol. Units add `conn_move` (unread bytes survive, the new owner gets
CONN_WAKE) and `serve_config_funnel` target lookups.

# ACME and cert

The ACME client runs one bounded issuance job on the event loop. OpenSSL supplies
P-256 keys, ES256 signatures, CSRs and certificate verification. The protocol flow
discovers the directory, looks up/registers the account, handles replay nonces,
creates an order, fulfills DNS-01 through Noise set-dns, polls
authorizations/order status, finalizes and downloads the PEM chain. HTTP uses the
existing resolver, HTTP/1 parser and TLS client, with a 30-second dial deadline and
10-second TLS handshake deadline. Up to 24 callers share or queue for the same
issuance buffer. An order serves all waiting callers for its domain, and the
oldest waiting domain starts next.

Linux storage follows the reference's certs directory, SEC1 account/key PEM,
wildcard filenames, modes and key-before-cert replacement. Cached pairs require
matching keys, SAN, validity, server usage and trust. Debug ACME directories permit
unknown roots while retaining the other checks. Explicit min-validity renews
synchronously; the expiry fallback renews after two thirds of the lifetime and
returns a still-valid pair while renewing asynchronously; renewal timing is under [Renewal and tls-alpn-01](#renewal-and-tls-alpn-01).
We skip the reference's best-effort `LookupTXT` before set-dns (`feature/acme/cert.go`),
since our resolver has no TXT lookup.

LocalAPI cert type selection survives deferred issuance, and supports cert/crt,
key and key-first pair responses. Write operators and TS_PERMIT_CERT_UID have the
reference's access. The CLI supports cert-file/key-file, stdout, unchanged-file
messages, default names and min-validity. The acme omit tag removes the CLI and
cert/set-dns routes; the certificate API returns the reference's uncompiled error.

The cert scenario passes all four CLI/daemon pairings. It uses the pinned fake CA,
wrapped with ES256, nonce and DNS-01 value checking, and testcontrol's set-dns hook.
It verifies issuance for node0.test-tail.ts.net, file contents/modes, second-command
cache reuse, LocalAPI types/errors, cert-only UID access and forced renewal.
The omitted-acme matrix passes against ts_omit_acme. The acme-jws, csr and
acme-object oracles each pass 1000 cases at seed 1 against Go crypto/x/acme.
The object oracle calls Go's Discover, GetOrder and GetAuthorization methods.
The CSR oracle also covers a 63-character hostname plus suffix. OpenSSL's name
helper otherwise rejects its Common Name at 64 bytes; explicit UTF-8 ASN.1 keeps
the reference's longer valid DNS names.

## Renewal and tls-alpn-01

A valid cached certificate is returned at once. Whether to renew follows
`shouldStartDomainRenewal`: a time drawn uniformly from the ARI suggested window,
or 2/3 through the lifetime when ARI fails, cached per domain until the next
issuance. The first request after start-up or issuance starts a background check
job (directory, `renewalInfo/<AKI>.<serial>` GET). It records the time and
continues into issuance when that time has passed or a caller is waiting. Later
requests compare against the cached time. Renewal orders carry ARI `replaces`
unless `TS_DEBUG_ACME_FORCE_RENEWAL` is true. Successful issuance writes the store
and forgets the domain's time. The next handshake reads the new pair from disk,
so new connections switch at once and open ones keep their certificate. One job
runs at a time; the hourly refresh and handshakes do not start a second one.

The reference has no backoff between renewal attempts: each request after a
failure may start the next one. Its backoff is the ACME client's per-request
retry, which we match: 5xx, 429 and badNonce resend the same request after
Retry-After or 1 s doubling to 10 s, plus 1-1000 ms of jitter, until the caller
gives up or the order's 30-second deadline expires. This deadline also applies to
background renewals, so a retrying name releases the shared buffer for other
domains. The reference can retry indefinitely in a background context and uses
separate locks for each domain. LocalAPI never answers 429.

tls-alpn-01 matches `shouldUseACMETLSALPN01`: Funnel on `<domain>:443`, not a
wildcard, and either a previous certificate or a bring-your-own name (Funnel on
a name that is not a CertDomain). A failed tls-alpn-01 order after the account
step restarts as dns-01, except for bring-your-own names. The challenge
certificate (P-256, serial 1, 24 h, KeyUsage, serverAuth, CA:FALSE, SAN and the
critical acmeIdentifier) lives in the job until it ends. Serve answers
`acme-tls/1` only when the ClientHello offers it for the pending name, on HTTPS
and TLS-terminated listeners. HTTPS presents the challenge certificate and closes
after the handshake, as Go's HTTP server does with a protocol it has no handler
for. `cert/` and the refresh accept bring-your-own Funnel names.

Proof: `cert-renew` passes ref,ref, ours,ref, ref,ours and ours,ours. The fake CA
overlay issues 10-minute certificates, gives certificates 1 and 2 an ARI window
6 s after issue and certificate 3 one 25 s after, offers tls-alpn-01 and validates it by dialing node1:443 as
Funnel ingress from node0 with only `acme-tls/1`. The transcript shows the first
dns-01 issuance and its ARI lookup, the due probe still served cert1, a
tls-alpn-01 renewal with `replaces=cert1`, then two 503s on newOrder retried
after 1 s and 2 s, a refused tls-alpn-01 falling back to dns-01, and HTTPS
answering throughout. After a restart the daemon serves cert3 from disk with one
ARI lookup and no issuance. Restarted again after cert3's window passed, the
first check finds it due and renews it as cert4. Oracles `acme-ari` (CertID and window against
tempfork/acme `FetchRenewalInfo`, 2000 cases) and `tls-alpn-cert` (extensions,
subject, validity and self-signature against x/crypto `TLSALPN01ChallengeCert`)
pass. Units cover the ARI and expiry rules, the retry schedule and the dns-01
fallback.
