# PeerAPI and exit DNS

| Behavior | Status | Proof |
| --- | --- | --- |
| TUN listeners per node address, deterministic ports and Hostinfo peerapi4/peerapi6/peerapi-dns-proxy | have | `exit-node-dns`, `unit_peerapi` |
| Source identity, browser Host/Origin/Referer rejection, DNS owner, exit ACL and capability checks | have | `exit-node-dns`, `unit_peerapi` |
| `/dns-query`: DoH POST and GET, JSON debug GET, error methods/types/encoding | have | `exit-node-dns` |
| `/`, unknown paths, disabled Taildrop/connector and debug access including `/v0/dnsfwd` | have | `unit_peerapi`, `exit-node-dns` |
| `/v0/doctor`: authorized diagnostics as streamed HTML, 403 without debug access, 404 with `doctor` omitted | have | `peerapi-doctor`, `unit_peerapi`, `check-omit-doctor` |
| `/v0/env`: Hostinfo, real UID, arguments and environment as JSON | have | `peerapi-doctor` |
| `/v0/interfaces`: default route, CGNAT warning and Linux interface table as HTML | have | `peerapi-doctor` |
| `/v0/metrics`: Prometheus client metrics as plain text | have | `peerapi-doctor` |
| `/v0/magicsock`: DERP, learned addresses and per-peer paths as HTML | partial | `peerapi-doctor` |
| `/v0/sockstats`: Linux socket-stats unavailable page as HTML | have | `peerapi-doctor` |
| `/v0/wol`: authorized POST sends a broadcast magic packet and returns `SentTo` and `Errors` | have | `peerapi-doctor`, `exit-node-dns` |
| Exit-node DNS via PeerAPI, with the exit node's resolver and UseWithExitNode policy | have | `exit-node-dns`, mixed daemon pairings |
| `/v0/drive` authorization and proxy to per-user WebDAV servers | have | `drive`, both mixed pairings, and `unit_peerapi_drive`. See [Taildrive](drive.md#peerapi-proxy). |

PeerAPI is layered above engine and DNS. It admits eight simultaneous connections with
2 KiB request/reply buffers and a shared HTTP/1 parser. Unknown sources are closed;
known peers without DNS permission receive `403 DNS access denied`. The actual DNS
forwarding endpoint in v1.104.7 is `/dns-query`; `/v0/dnsfwd` is a debug endpoint.

# PeerAPI connection slots

The reference serves each PeerAPI connection in its own goroutine, with keep-alive and no
time-outs. Ours keeps a fixed budget, and a peer can see three differences:

- At most 8 requests are served at once (`PEERAPI_CONNECTIONS`), and one peer holds at most 4 of
  them (`PEERAPI_PEER_CONNECTIONS`), so other peers always keep the other half. Every reply
  carries `Connection: close`, so the exit-node DNS forwarder opens one connection per query; a
  burst of more than 4 queries from one client is served 4 at a time, each in about one upstream
  round trip, and the rest wait instead of failing.
- A connection without a slot waits unread in one of 8 waiting entries (`PEERAPI_WAITING`, 88 B
  each) and moves into the next slot its peer may take, oldest first. With those full too, the
  listeners pause: the kernel keeps further connections in its listen backlog (64 deep, past
  which it drops handshakes for the peer to retry), and the userspace stack drops their SYNs so
  the peer resends them. Nothing is reset for lack of room, except a userspace-stack handshake
  that was already under way when the last waiting entry filled.
- The request headers must arrive within 10 s of acceptance, however slowly they trickle;
  then the connection closes. Time spent waiting for a slot counts.

Proof: `unit_peerapi_slots` (share, waiting, listen backlog, a request trickled one byte every
2 s closes at 10 s) and `unit_conn_lwip` (a paused userspace listener drops the SYN and accepts
the resent one).

# PeerAPI routes answered differently

Debug replies require the target's debug capability and either common ownership or a
debug-peer grant from control. Unsigned PeerAPI-only peers receive 403 even with a grant.
The router profile omits these debug routes. Our authorized `/v0/goroutines` returns 500
"not wired up" because the daemon has no Go runtime. The reference returns 200 with a stack
dump. Both daemons return 500 "not wired up" for authorized `/v0/dnsfwd`.

The debug pages are bounded to 65,535 bytes per reply. `/v0/env` reports native Linux
Hostinfo and the process's actual arguments and environment. The interface table uses
the network monitor's bounded snapshot. Magicsock reports its current native path state.
The page omits DERP creation times and per-endpoint Go pong history, and rows follow native
table order. See [Doctor](logtail.md#logtap-debug-daemon-logs-bugreport-and-doctor) for
`/v0/doctor`.

WoL is built in the router profile. An authorized peer shares the owner's user ID with
both nodes untagged, or holds the wake-on-lan peer grant. Unsigned PeerAPI-only peers
always receive 403. The POST accepts `mac` in a URL-encoded form or query and broadcasts
from the first eligible IPv4 address on each interface in the monitor's snapshot.

# Taildrop

| Behavior | Proof |
| --- | --- |
| PeerAPI PUT streams to sender-specific partials; interrupted upload, GET block hashes and explicit Range resume | `taildrop`, `unit_taildrop` |
| LocalAPI retries resume after matching SHA-256 blocks and replay the first mismatch | `taildrop` checks the wire Range and Content-Length, full file contents and outgoing progress in both mixed pairings |
| Same-user untagged sender or file-send grant; receiver file-sharing capability | `taildrop` tagged-sender 403; `unit_taildrop_policy` cross-user IPv6 grant |
| Linux profile inbox path, 0700 directories, deduplication and numbered conflicts | `unit_taildrop`, `taildrop` |
| LocalAPI targets, files list/get/delete and PUT file-put | `taildrop`, including a 40 KB inbox listing and missing-file error redaction |
| LocalAPI multipart POST file-put sends parts in order and stops on the first failed PUT | `taildrop` compares delivered contents, manifest IDs and per-file progress, malformed manifest, short and long parts, and a 64-file manifest with 180-byte names. The final response retains the first peer Content-Length. |
| Multipart manifest entries on the IPN bus: the first once the manifest JSON is decoded, before its MIME delimiter; the rest with the next part's start or the request's end | `taildrop` records the notification sequence |
| `file-targets` encodes full target nodes beyond one LocalAPI piece | `taildrop` compares a target advertising 1,000 routes against the Go encoder |
| IPN bus start and progress for outgoing transfers, receive completion and FilesWaiting | `taildrop` mixed in both directions |
| Completed outgoing transfers in later progress notifications, cleared on every profile switch | `unit_localapi_file_history` |
| Interrupted partials expire an hour after the first failure, including after failed retries. On inbox open, existing partials get a fresh hour when `_taildrop-received` is set. | `unit_taildrop_cleanup`, `taildrop` |
| CLI cp/get, multiple files, named stdin, Unicode names, verbose output, --targets, --wait, and conflict skip/rename/overwrite | `taildrop` in all 16 CLI/daemon pairings |
| Two incoming and two outgoing slots, one incoming per sender; failed write leaves no final file | `unit_taildrop` pool exhaustion and RLIMIT_FSIZE failure |
| An upload body below 60 KiB a minute ends with 408 and keeps its partial | `unit_peerapi_taildrop` rate floor |
| GET /v0/put/ lists the sender's partials in one pass over the inbox, yielding every 64 entries | `unit_taildrop_list`, `unit_peerapi_taildrop` readdir counts |

The scenario transfers 3400000-byte files in both directions and verifies their
SHA-256 values. It also interrupts a 70000-byte PeerAPI upload, checks the two
SHA-256 block responses, resumes it with Range, and verifies the retrieved bytes.
For automatic retries it checks the offsets and remaining lengths on the wire
for both a matching short block and a mismatching full block.
The SDK uses the same generated Go Unicode 15.0.0 graphic-character ranges as
the pinned reference. `tools/taildrop-unicode.go` regenerates the 1503-byte const
table. Filename UTF-8 decoding reuses the existing JSON codec's rune decoder.

`TAILDROP_INCOMING_MAX` and `TAILDROP_OUTGOING_MAX` are both 2, and one sender holds at
most one incoming slot, so a single peer cannot keep every other sender at 503. The
reference has no slot limit, so a sender of two files at once gets 503 for the second here.
An upload must also bring 60 KiB in every minute (`PEERAPI_PUT_WINDOW_BYTES`), or it ends
with 408 "upload too slow" and keeps its partial for a resume. The 10-second idle limit
alone lets one byte every 9 seconds hold a slot forever. About 1 KiB/s is below what a phone
on GPRS moves; the reference has no such floor.

The reference sorts the whole `GET /v0/put/` partial listing. Ours reads the inbox once,
sorting each batch of up to 32 names and 864 bytes (at least 3 of the longest), so a sender's
list is sorted, byte for byte as the reference's, when it fits one batch. A sender with
more partials gets each batch sorted and the batches in directory order. The reference's
own sender never asks for this list.

Incoming storage
has one 4096-byte comparison buffer per slot; HTTP body pieces go directly to
disk. Each outgoing relay pauses LocalAPI input until it can consume another
4096-byte batch. Checksum negotiation uses one replay block of at most 64 KiB,
touched only when the peer returns a block checksum. Authenticated transfers
have no body-idle timeout.

The reference keeps outgoing history in memory until the active profile becomes
empty or the daemon exits. It has no age or count limit. A direct switch between
two signed-in profiles keeps it, so the new profile's notifications list the old
profile's files. Ours clears the history on every switch (a change of node ID)
so that one profile's file names never leak to another.

Ours keeps up to 1,024 finished transfers (`FILE_HISTORY_MAX`) in 256 KiB of
IDs, names and encoded JSON (`FILE_HISTORY_BYTES`, in `.bss` and touched only as
it fills), dropping the oldest past either bound. One entry with a short name
takes about 240 bytes, so a session of 1,000 files fits. Each notification
carries at most 28 KiB of entries (`FILE_HISTORY_NOTIFY_MAX`) so it fits the
32 KiB LocalAPI watch buffer: live transfers always, then the most recent
finished ones. The reference sends every entry in every notification.

Remaining work and incremental product-cost estimates, not measurements:

| Missing behavior | Estimated bytes | Reason deferred |
| --- | ---: | --- |
| Remaining PeerAPI framing details | 500–1500 | Uncommon PeerAPI transfer edge cases |

The core supports files of arbitrary disk-supported size with fixed RAM. After a
shorter offset-zero retry, we truncate the partial to the received length before
publishing it. v1.104.7 can publish the stale suffix from the previous upload.
Both receivers hash the partial in one request and open it again for the
resumed PUT. A separate process with inbox access can change the partial
between those requests, so the resumed upload can include a changed prefix.
`file-targets` writes one target at a time into the LocalAPI output buffer as the
client reads, from the current netmap; the list ends early if the last target sent
leaves the netmap. The netmap's peer, arena, and token limits, including 64 KiB of
encoded metadata per node, bound each target. The CLI streams the inbox
list, file targets and status. The relay has 8 KiB each for the peer's
result and combined multipart replies. Multipart stores each manifest entry's
status, ID, PeerID and name in a 256 KiB index per request
(`FILE_MANIFEST_BYTES`, touched only as far as the manifest fills it): about
1,000 entries with 180-byte names. A larger manifest gets 400
`invalid manifest: manifest too large`; file contents are never buffered. MIME delimiter and header lines are bounded to 4096
bytes, with a 250-byte boundary limit. File bytes stream through the same relay
as PUT. Uncommon malformed MIME and manifest inputs can differ in error text.
