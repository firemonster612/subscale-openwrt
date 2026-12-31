# Logtail

`src/logtail/` ports what tailscaled uses of `logpolicy` and `logtail.Logger`. Every
`log_printf` line, through a tap in `base/fmt.c`, becomes the reference's envelope
`{"logtail":{"client_time","proc_id","proc_seq"},"metrics","v","text"}\n` ("[v1] " and "[v2] "
markers set `v` and are removed; `metrics` is clientmetric's N/S/I delta at most every 15 s,
names every 4 h) in a 128 KiB RAM ring. By default, two seconds after a line arrives, the
oldest entries go out as `drainPending` frames them, `[e1\n,e2\n]`, in batches of up to 16 KiB or
one larger entry up to the 112 KiB upload bound. A body over
256 bytes is sent as one zstd frame (libzstd level 1, window log 16, a context created and
freed per body, built in the idle TLS record buffer) when that saves more than 64 bytes, with
`Content-Encoding: zstd` and `Orig-Content-Length`. The POST goes to `<log
target>/c/tailnode.log.tailscale.io/<private ID>`, without User-Agent, bounded by 45 s. A failure is printed once per distinct error and the same body is resent after
Retry-After or 30-60 s, at most 5 minutes; success after failures is reported. More pending
lines go out at once after a success. c2n `POST /logtail/flush` answers 204 and starts a
waiting upload, as `TryFlushLogs`, and so does a bugreport once its lines are logged; GET
answers 405.

The log ID file is `logpolicy.Config` in `<logs dir>/tailscaled.log.conf`, the logs directory
being `TS_LOGS_DIR` (when it is a directory), `$STATE_DIRECTORY`, `/var/lib/tailscale`, the user
cache directory or the working directory. It is tab-indented JSON without a trailing newline,
mode 0600 in a 0750 directory, replaced with new IDs when missing or invalid as
`Config.Validate` decides. The file and `LogID: <public ID>` exist whether or not logging is
disabled. `Hostinfo.BackendLogID` carries the public ID, and bugreport markers are
`BUG-<public ID>-<time>-<random>`.

Opt-outs: `--no-logs-no-support` sets `TS_NO_LOGS_NO_SUPPORT=true` in every build; either
prints "You have disabled logging. Tailscale will not be able to provide support.", after
which nothing is buffered or uploaded and the ring stays untouched. Every check of the
opt-out (logging, bugreport markers, Hostinfo) reads the variable as `strconv.ParseBool` does.
While opted out, in every build as in the reference, Hostinfo carries `NoLogsNoSupport: true`,
and a netmap whose self node has `https://tailscale.com/cap/data-plane-audit-logs` is not
applied: the node saves `WantRunning=false`, sends the IPN bus `ErrMessage` "tailnet requires
logging to be enabled. Remove --no-logs-no-support from tailscaled command line." with its
prefs, and shows "The local log is misconfigured: " and that text as a health warning until
the daemon restarts. The reference shows the warning only from its next health check (the
next map response); ours shows it at once.

The log target is `getLogTarget`'s: the system policy's `LogTarget`, else `TS_LOG_TARGET`.
The daemon loads the policy file before logging starts, so the first upload already goes
there. A target is kept, with the non-default log target warning, whenever `url.Parse` gives
it a host: the scheme in any case, an empty port meaning the scheme's. A kept target our
client cannot send to (a scheme other than http and https, user info, a query or fragment,
a host escape, port 0 or above 65535) is still kept: each upload fails, the reason is printed
once, and nothing goes anywhere else. A target without a host, or one `url.Parse` rejects
(control characters, a bad port, a character not allowed in a host name, a missing `]`,
a missing scheme, a colon in a scheme-less first segment), prints the reference's
"logpolicy: invalid TS_LOG_TARGET ...; using default log host" with its reason, and uploads
go to `https://log.tailscale.com`.

`TS_DEBUG_LOGTAIL` writes `logtail started` to stderr and adds it to the upload
as the first log entry. `TS_DEBUG_LOGTAIL_WAKES` prints
`logtail: try drain wake, numHTTP: N` to stderr on scheduled or explicit drain
wakes. The count includes POST attempts, and the diagnostic bypasses the log tap
and uploader. Both boolean knobs default to false and use `strconv.ParseBool`
spellings. An invalid nonempty value exits at startup.

`TS_DEBUG_LOGTAIL_FLUSHDELAY` overrides the two-second delay with a Go duration.
An unset or empty value keeps the default, or wakes immediately under `IN_TS_TEST`.
Zero and negative durations wake immediately. An invalid duration exits at startup
with the parse error. Positive delays are rounded up to the event loop's millisecond
resolution.

A live non-keepalive map with `Debug.DisableLogTail` stops new uploads and retries
for the lifetime of the daemon. A POST already in flight may finish. The daemon
sets `TS_NO_LOGS_NO_SUPPORT=true`, which affects later bugreports and audit-log
checks. Existing logtap listeners keep receiving entries. The `logtail-knobs`
scenario compares drain timing and diagnostics against the reference through the
collector, then checks the keepalive exception, bugreport opt-out, and live logtap
after uploads stop.

Proof: `unit_logtail_ring` (order, wrapping, dropping the oldest, entries larger than the
ring), `unit_logtail_body` (envelopes, level markers, the text bound, framing with the drop notice,
the 16 KiB split, zstd round trip and the size rules, request heads), `unit_logtail_url`
(where each log target's uploads go: the host, port, Host header and path of kept targets,
the failure reason of kept targets we cannot send to, and the reference's reason for falling
back), `unit_metrics` (the delta encoding) and `unit_dns_os` (a line the DNS worker logs reaches
the uploader once, before the lines the loop logs after it). Scenario `logtail` passes all four pairings:
node0 restarts with logging off by environment (`TS_NO_LOGS_NO_SUPPORT=t`) and by flag
(message, no uploads, NO-LOGS bugreport marker, c2n 204 and 405, `Hostinfo.NoLogsNoSupport`);
opted out while control grants `DataPlaneAuditLogs` (the health warning, and
`WantRunning=false` kept across a restart until `up`); on against the harness log sink
(`harness/scenario/logsink.go`, which keeps URL, headers and envelope keys, never text: path,
compressed headers, framing, envelope keys, one process, `proc_seq` from 1, RFC 3339 times,
text ending a line, valid `v` and `metrics`, bugreport marker with the log ID,
`Hostinfo.BackendLogID`); then as the other implementation's daemon on the same directory and
back, keeping the file and the upload path; and last with a policy file whose `LogTarget` (an
upper-case scheme) wins over `TS_LOG_TARGET`, its path getting the uploads.
`check-omit-logtail` runs it against the reference built with `ts_omit_logtail` in all four
pairings: no file, no message, no upload, `/logtail/flush` unknown, a zero
`Hostinfo.BackendLogID` and bugreport ID, and the flag's `BUG-NO-LOGS-NO-SUPPORT-...` marker.

Differences, by design or pending:
- Lines wait in a 128 KiB RAM ring. The reference uses two filch files of up to 50 MiB on disk. Nothing is written to flash, unsent lines die with the process (there is no
  shutdown flush, "flushing log." or "logger closing down"), and a previous run's lines never
  reach the server. A full ring drops its oldest entries and the next body starts with
  `----------- N logs dropped ----------`; the reference's memory buffer drops the newest.
- Ordinary `log_printf` lines stay within 1 KiB each. Debug-log accepts 16 KiB of text
  per entry and the upload body can hold one fully escaped entry. The other bounds are
  1 KiB of metrics per entry, 1 KiB for the log ID file and 1 KiB kept of an error reply.
- Uploads include `log_printf` and debug-log lines. The forked DNS worker's lines (the mode, `dns: Set: ...`, no upstream resolvers)
  are sent to the loop as one SOCK_SEQPACKET message each on the worker's existing
  socketpair, ahead of its state, and the loop uploads at most 32 of at most 512 bytes per
  transaction, so each is uploaded once, in order. No other forked child logs before exec. No "Program starting" line, no JSON log records (`[v\x00JSON]`) and no hoisting of
  a `logtail` member, since our daemon writes text only.
- Each upload uses a new HTTP/1.1 connection, closed after the reply; the reference keeps one
  idle for an hour and may speak HTTP/2. TLS 1.3 is not forced, there is no bootstrap-DNS
  dial fallback, and no wait for the network to come up: every failure backs off 30-60 s.
- The legacy log-state migration from `/` and `$CACHE_DIRECTORY` and the temporary-directory
  fallback are pending. A node with no usable directory gets an unsaved ID.

## logtap, debug daemon-logs, bugreport and doctor

The `log_printf` tap in `base/fmt.c` is installed whenever logtail is built, as logpolicy
keeps its logger with logging off and only swaps in a transport that sends nothing. Every
line takes its `proc_seq`; its envelope is built only while uploads are on or a listener is
attached, then handed to each listener (`tapSend` in `sendLocked`) and, when uploading, to
the ring. An entry whose escaped text exceeds 4096 bytes keeps the longest prefix that
fits with its metadata and JSON framing. LocalAPI `GET logtap` (root, or the reference's
403 "logtap access denied"; other methods 405 "GET required") answers `text/plain; charset=utf-8` with
`{"text":"[logtap connected]\n"}` and then each entry as it is logged.
`tailscale debug daemon-logs [--verbose N] [--time]` prints each entry's text without
surrounding white space, skipping empty ones and those above `--verbose`, after its
`client_time` with `--time`, and ends with the stream ("EOF") or the daemon's status
("404 Not Found" without logtail). A 403 prints `Access denied: logtap access denied`.
As `RunWithContext` does, a command that fails after any LocalAPI 403 adds, for a caller
that is not root, a blank line, `Use 'sudo tailscale <arguments>'.` with the arguments as
CleanUpArgs left them, and `To not require root, use 'sudo tailscale set
--operator=$USER' once.` The reference adds them only when the returned error still
wraps the `AccessDeniedError`; ours adds them whenever the failing command saw a 403.
`logtail_record` writes `logger.Logf.JSON` records:
the metadata without metrics, `"v"`, and the record's member, to listeners and uploads but
not stderr.

`bugreport` logs the marker, the note (up to 767 escaped bytes in the CLI query),
`hostinfo.New`'s JSON, the health as one entry (`errors.Join` of every warning), `node info: nodeid="nodeid:N"
stableid=... expiry=...` and `public keys: machine="mkey:..." node="nodekey:..."` or
`netmap: no active netmap`, `user bugreport: envknob: K="V"` for each set knob, the
`UserBugReportOS` record (`null` on Linux), Tailnet Lock status and the node key
signature when locked, and with `--diagnose` the doctor's lines under
`diag: `, then replies. The diagnosis advances on the event loop, with up to eight
routes or one ethtool interface per turn. A step waits for an upload to complete while
the ring lacks room for its lines and an end marker. With uploads off it advances without
waiting for room. Each `--diagnose` request gets a full run of the checks: one that
arrives during another's run logs its marker and information at once and starts its run
when that one ends (the reference runs both at once, their lines interleaved). A client
that disconnects stops its run, as the reference's checks stop logging when the
request's context ends.
`--record` enables magicsock logging for up to twelve hours when it was off. It adds
an end marker after the client finishes sending its request body and releases the
logging setting if the recording enabled it.
Bugreport flushes the ordinary uploader after logging.

The doctor (`src/doctor/`, tag `doctor`) runs `permissions` (real, effective and saved
user and group IDs with their names, the groups, the capability sets), `routetable` (each
IPv4 and IPv6 route of every table, not cloned, as `RouteEntry` and `RouteEntryLinux`
format them), `ethtool` (per interface in index order, the enabled features sorted, and
warnings for the AWS ENA allowance counters, or each call's error), `dns-resolvers`
(global and fallback resolvers on Tailscale addresses) and `numchecks` ("4 checks"), then
`check routetable: <error>` if the dump failed. The permissions check takes up to 512
supplementary groups within the 1,024-byte log line.

PeerAPI `/v0/doctor` serves those same checks as escaped HTML. The receiver must expose
debug endpoints and the signed peer must share its owner or hold the debug-peer grant
for the connection's source address.
All methods reach the handler, with HEAD returning only headers. Omitting `doctor` makes
the path return 404. The daemon keeps one doctor run active across PeerAPI and bugreport.

Proof: `unit_localapi_logtap` (the listener bound, and over the socket a listener that
stops reading loses entries and stays connected while another gets every one and the
daemon answers), `unit_doctor` (each check's line shapes, group formatting, one run at a
time), `unit_logtail_room` (room granted at once, one waiter armed and woken by a
successful upload, a second refused), and `unit_localapi_bugreport` (over the socket with a
stub doctor of 1,000 lines a run and held uploads: markers before their runs, every line
uploaded once and in order, a request made during a run getting a full run after it, a
recording client that leaves mid-run stopping its run and still logging its end). Scenario
`logtap` passes in all four pairings, logging off and on: `logout` and `set` as nobody
(the hint), `debug daemon-logs`, then with
`--time --verbose=1`, a raw listener (head, first line, the members of bugreport's entries
and of its JSON record), a third listener that stops reading, `bugreport` with a note,
without, and `--record`, each compared line by line (markers, keys and the hostinfo JSON
normalized), temporary magicsock logs, and `bugreport --diagnose` with every doctor line, read from stderr and
sorted (link-local addresses normalized). With logging off and a log target set, nothing
reaches the log sink. `lock-filter` checks that the report includes the locked node's
full status and signature. `localapi-head` and `localapi-permissions` include `logtap`.
`check-omit-logtail` adds `logtap` (404 on both, no bugreport lines) and runs the omitted
CLI against a fixture with a full daemon's logtap stream. The same printer test runs
in the full build. `peerapi-doctor` compares authorized and denied requests, HTML and
HTTP framing. `check-omit-doctor` runs it and `logtap` against the reference built with
`ts_omit_doctor`.

Differences, by design or pending:
- At most `LOGTAIL_WATCH_MAX` (3) listeners, so they cannot fill LocalAPI's 8 connections;
  a fourth gets 503 "too many log listeners". The reference has no limit. A listener that cannot keep up loses the entries that do not fit behind what
  it has not read, up to its connection's 32 KiB output buffer; the reference drops what
  its 16-entry channel cannot hold. A single encoded entry larger than the output buffer
  also misses live listeners and can still upload. A line a
  listener logs while it runs is dropped from logtail.
- The reference rate-limits each log format (5, then one per 5 s, with `[RATELIMIT]`
  notices; `diag: ` is exempt). This daemon never does, as the reference with
  `TS_DEBUG_LOG_RATE=all`, which the scenario sets.
- `daemon-logs` trims ASCII white space only, and a stream line over 16 KiB ends it.
- A line of the IPN bus stream over 16 KiB ends the CLI's watch with `line too long`, so
  `serve` in the foreground exits 1 with that message. The reference has no such limit.
- The hostinfo line shares the Linux fields of `debug hostinfo`. Go architecture and
  version fields are n/a in the native daemon. Envknob lines list the set knobs this
  daemon implements. JSON records use the existing bounded logtail entry buffer.
- The checks run in order. The reference runs each request's checks in parallel through
  a 20 ms `SlowLogger`. The route limit is 1000 on both. Our ethtool check takes 64
  interfaces and 1024 strings per set (the reference takes 32768). Errors other than
  EPERM, ENOENT, EACCES, ENODEV, EINVAL,
  ENOTTY and EOPNOTSUPP print as `errno N`.
- The `ts0` features differ: this daemon's TUN does not turn on the reference's checksum
  and segmentation offloads (`TUNSETOFFLOAD`), a data-plane difference the doctor shows.

## debug-log

`POST /localapi/v0/debug-log` takes a JSON `Lines` array and optional `Prefix`.
It uses `debug-log` for an empty prefix, flushes pending uploads after logging,
and returns 204. A request may write 60 lines initially, then earns one line
every 20 ms. The event loop resumes paced requests without blocking other clients.
The input streams into a memfd capped at 256 KiB of request JSON, using one 16 KiB
decode buffer per request. Debug-log keeps up to 16 KiB of text per entry and preserves
embedded NULs. Percent directives in Prefix are treated as literal text. Text beyond
the entry limit is cut without the reference's omitted-byte suffix.
Without `logtail`, the route returns 501. Without `debug`, it is absent.
`debug-log` compares status, body, and the resulting logtap entries.

## Network flow logs

When control grants the data-plane audit capability and supplies both log IDs,
the daemon sends a separate stream to the `tailtraffic.log.tailscale.io`
collection at the reference log host. Each record covers five seconds from the
first packet and uses logtail's two-second upload delay. The record includes
node metadata, virtual and subnet flows, anonymized exit flows and physical
WireGuard traffic. Live logtap listeners receive audit records too. The `log-exit-flows` capability enables full exit tuples.
The `netlog` scenario compares uploaded JSON and packet and byte counts, with
timestamps, process ID and the ephemeral WireGuard port normalized.

A window holds at most 256 flows and 16 KiB of node metadata. Filling either
bound ends the window early. Node metadata that cannot fit in an empty window
drops the flow. Up to two serialized windows wait for upload, including any
upload in flight. Each POST carries one window. Further windows are dropped
until space is available. A
stopped stream has five seconds to finish uploading its queued records. The
reference uses a 256 KiB record limit and larger in-memory queues. Physical UDP
receives use the active magicsock paths to look up the peer. The reference keeps
a separate endpoint index. The router omits `logtail`, which also omits `netlog`.
