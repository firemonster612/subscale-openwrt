# Taildrive

## Share management

The full build implements `tailscale drive share|rename|unshare|list`. The CLI
sends a cleaned absolute path and displays the name and path as typed when a
share is created. LocalAPI `drive/shares` requires the self node's `drive:share`
capability, and has no separate operator check. It checks that the cleaned path
is a directory and sets `who` from the Unix socket credentials. The supplied
`who` value does not select a different user.

`DriveShares` is part of the active profile's saved preferences. Shares are
ordered by name. Adding replaces a share of the same name. New names and
removals use lowercase trimmed names, while rename looks up the old name as
supplied. The compact preference has room for 4,095 bytes of JSON. An edit that
would exceed that limit leaves the saved shares intact. Removing the last
share yields `null`. On Linux, `PUT drive/fileserver-address` returns 201. The
reference only uses that address on platforms that cannot launch per-user
children.

The IPN bus sends `DriveShares` when the share list changes. Removing the
last share or losing the `drive:share` capability sends an empty list. A
watcher requesting initial shares gets the saved list when sharing is
enabled. The `drive` scenario compares these notifications and CLI and
LocalAPI responses with the reference, including the share list after a
daemon restart.

## Per-user file servers

At backend start and after a successful share edit, the daemon rebuilds the
file servers from the active profile. Each owner gets one child with all of
their share names and paths. The daemon probes `sudo -n -u` with the
daemon's help command, then `su -c true`, then uses its own user if it is
unprivileged. The `su` command quotes the executable and every share
argument. The sudo probe, su probe and file server startup each have a
three-second deadline.

Each server's first stdout line must contain a 64-digit token and a
nonzero IPv4 loopback port. The daemon clears the address when the
child stops and restarts the process with exponential delays from 2 ms to
30 seconds, resetting the delay after 30 seconds without a failure.
Shutdown and share edits stop the previous children. After a share edit,
the supervisor waits for the old child to be reaped before reusing its slot. On Linux,
`PUT drive/fileserver-address` still returns 201 and the per-owner
addresses come from the children.

`DRIVE_OWNER_LIMIT` allows eight owners per profile. The daemon tracks
the first eight owners in sorted share order and leaves additional owners'
shares in the saved list. `DRIVE_SHARE_LIMIT` derives a maximum of 170
argv pairs from the preference size. The child address line is capped at
81 bytes including the newline. `OMIT=drive` excludes supervision, the CLI
handlers and both LocalAPI routes.

`unit_drive_supervisor` checks sudo, su, and self selection, root refusal
on the self path, and grouping and quoting of share arguments. The
`drive` scenario checks a child runs as the owner of a private share,
restarts after it is killed, and is retired on removal.

## PeerAPI proxy

PeerAPI `/v0/drive` requires the sharer's `drive:share` node capability
and the connecting peer's `tailscale.com/cap/drive` grant. Per-share and
wildcard grants take the strongest permission. A write with no permission
returns 404 with `not found`; a share that does not exist gets an empty 404. A write with read-only permission returns
403 with `permission denied`. Read requests hide shares the peer cannot
access. Remote-share discovery uses the accessor permissions described below.

The daemon cleans the decoded path, looks up the share's owner, and sends
the request to that owner's loopback server with the token and share
prepended. It strips the share prefix from `Destination` and tagged `If`
paths. A destination in a different share gets 400. An available share
whose file server has yet to report an address gets 500. A failed
connection to its reported address gets 502. PROPFIND lists authorized
shares at the drive root. The owner child prefixes share-relative hrefs
in PROPFIND and lock roots before streaming its XML.

There are four proxy slots. Each has two 3,360-byte queues and a
1,024-byte read step. Forwarded request and response heads have a
2,304-byte limit. PeerAPI allows 799 raw path bytes, 1,023 bytes per HTTP
line and 64 KiB of total header bytes. The serialized grant array must
fit in 3,359 bytes or the proxy rejects it with 500. An oversized request head gets 431. A request takes a slot
only after authorization, and one peer holds at most two. When all slots
are occupied or the peer holds two, a new drive request gets 502 with an empty body. Response
framing failures yield 502 before headers, or close the connection if
the reply has begun. The proxy revisits each connection after at most 16
read steps per direction and uses PeerAPI's 10-second idle timeout while
reading the request and streaming the response, but not while the child
works on a fully sent request. Each body byte restarts that timer, so after
the first 10 seconds a request body must also average 1 KiB/s or the proxy
closes the connection. The reference has no such floor.
It streams fixed-length and chunked bodies.

Virtual PROPFIND uses the child XML parser's 64 KiB input, 16-level
nesting, 64-property and 8 KiB property name limits. It buffers one
XML record and a snapshot of the visible share names in the proxy queues. `OMIT=drive` excludes the
route, the collection renderer and the proxy slots.

The `drive` scenario compares the two implementations and both mixed
pairings. It exercises root discovery, GET, chunked PUT, PROPFIND, LOCK,
same-share MOVE and refusal of a read-only PUT. It records daemon and
child RSS.

## Accessing remote shares

The local WebDAV listener accepts connections on Quad100 port 8080
at `100.100.100.100` and `fd7a:115c:a1e0::53`. It closes the connection
if the self node lacks `drive:access`, or if the source is neither one of
the self node's addresses nor loopback. The reference accepts any source
that reaches Quad100, such as a LAN host routed through this node. A PROPFIND at the root lists the
tailnet domain. The domain lists each online peer that advertises a
compatible PeerAPI endpoint and grants `tailscale.com/cap/drive-sharer`
on one of its addresses. Directory names use the reference display name
and sort lexically. An explicit request looks up the named peer. The
remote PeerAPI checks access to its shares on each request.

The accessor sends delegated requests to the peer's `/v0/drive` route.
It makes `Destination` and tagged `If` paths relative to the peer, rejects
a destination on a different peer, and prepends the domain and peer to
PROPFIND hrefs and LOCK roots. It streams the response through the same
bounded queues as the PeerAPI proxy. PROPFIND reads current metadata
from the peer on every request. The reference caches it for ten seconds.

The accessor shares PeerAPI's eight front connections and four proxy
slots. At most two front connections and two proxy slots are reserved
by local WebDAV traffic at any time. Virtual listings snapshot paths in
one 3,360-byte queue. A listing that exceeds this bound returns 431.
The accessor requires the PeerAPI server and netstack builds.
Userspace networking can reach the same listener through Subscale's
outbound proxy without a kernel route to Quad100.

The `drive` scenario compares root, domain and peer PROPFIND, GET,
chunked PUT, LOCK, and MOVE with a tagged condition through Quad100 in
both implementations and mixed pairings. It checks that a node without
`drive:access` has its connection closed and exercises a userspace
accessor through SOCKS.

## WebDAV child

The full build runs `serve-taildrive <name> <path>...` as a daemon subcommand.
It listens on `127.0.0.1:0` and prints one line with its 256-bit lowercase
hex token and listener address separated by `|`. The child keeps the caller's
UID. `OMIT=drive` leaves the subcommand out of daemon argument parsing, as
`ts_omit_drive` does.

The child cleans the decoded URL path before checking the token in constant
time and looking up the share. It implements OPTIONS, GET, HEAD, POST, PUT,
DELETE, MKCOL, COPY, MOVE, LOCK and UNLOCK using the v1.104.7 WebDAV fork's
status, bodies and headers. GET, HEAD and POST use the shared HTTP file response code,
including multipart ranges. PUT streams to the target file. COPY and MOVE
accept a share-relative Destination. The reference clears Host, so a
Destination with an authority gets 502. Share paths follow symlinks like the
reference's WebDAV filesystem.

Taildrive tries the exact spelling first. For a non-ASCII path that returns
ENOENT, it resolves each non-ASCII component by comparing NFC and takes the
first matching directory entry in filesystem order. Like the reference, it reads
the whole parent directory even after a match. Missing components keep
their requested spelling. Directory reads return the on-disk names. In
PROPFIND, the requested portion of the href keeps its URL spelling and
displayname comes from the on-disk entry. The NFC tables come from the
reference's pinned `golang.org/x/text` v0.43.0, Unicode 17.0.0.

PROPFIND accepts Depth 0, 1 and infinity, with infinity as the default. An
empty body requests all properties. The fork parses allprop's include list
and ignores it when rendering the multistatus. All responses use share-relative
hrefs. Linux advertises creationdate in propname and returns 404 when asked for its value.
A named lockdiscovery query returns a 404 propstat. PROPPATCH stores no
properties. Its 207 response groups
protected properties under 403 and remaining properties under 424. A patch
containing only dead properties
returns a 403 propstat on writable files and a 500 if opening the resource
read-write fails, as on a directory.

LOCK supports exclusive write locks at Depth 0 or infinity. It uses the NFC
lookup before checking whether the target exists. A LOCK on a missing
resource makes an empty file and returns 201. Shared locks return
501. An empty body refreshes the lock identified by the single token in
the If header. UNLOCK and refresh use the token in the current share,
regardless of the requested path. The child uses a clock-seeded decimal
counter across shares. Timeout accepts Infinite and up to 4,294,967,295
seconds. Infinite locks report Second-0. Every lock expires after at most
3,600 seconds (`DRIVE_LOCK_LIFETIME_MAX`), and a longer Second-N reports
Second-3600. The reference keeps Infinite and long locks until UNLOCK. Locks
expire when the table is next consulted, with expiry deferred while a request
holds the lock.

The child's table allows eight persistent locks across all shares. The fork
has a growable table. Subscale returns 507 for a new lock when all eight
slots are occupied, and 400 for more than 1,024 bytes of raw owner XML.

The child uses Linux `PR_SET_PDEATHSIG` to exit with its parent. It polls up
to 64 connections and hands readable sockets to four workers. Each worker
has a 32 KiB stack, an 8 KiB receive buffer, 16 KiB each for the request
line and captured header values, and two 4 KiB disk paths. Request heads
are capped at 16 KiB and decoded paths at Linux `PATH_MAX` (4,096 bytes).
The eight temporary lock slots cover two paths per worker. Directory walks
reuse a 1 KiB read buffer. DELETE can open up to 1,000 directory levels
and store up to 4,096 bytes of names along the active branch, including
one NUL per name. Walks also observe the process's descriptor limit.

Like the reference, file responses send the whole file when the selected
ranges would send more bytes than the file contains. Idle sockets leave
other clients free to make requests. Unlike the reference, the child closes
a connection idle for 10 seconds, and a worker gives up on a read or write
that makes no progress for 10 seconds.
COPY processes up to 1,000 levels, including the root entry. DELETE keeps
trying siblings after an error and reports the first failure if the
directory remains. A tagged `If` condition cleans its resource path before
checking locks.

Property and lock XML are streamed through Expat 2.7.2 or newer. Requests
over 64 KiB, 16 levels or 128 KiB of parser allocations return 400. Property
requests also return 400 above 64 properties or 8 KiB of expanded names. DTDs are rejected. Multistatus responses stream through the
worker's 8 KiB output buffer. Infinity walks resume each parent directory
from its saved offset, using one filesystem descriptor at a time. Listings
skip paths that would exceed Linux's disk path limit or the child's decoded
URL path limit. The latter includes the share name and token.

The `taildrive-child` differential scenario runs both binaries against the
same fixture and compares status, headers and bodies. It also drives a
recursive COPY and DELETE of 1,000 files, four concurrent GETs and PUTs,
and a Depth 1 allprop listing of 2,000 files under the child's RSS limits.
The scenario checks LOCK, refresh, UNLOCK and conflicting writes against
the fork, including named lockdiscovery queries. The `webdav_propfind`,
`webdav_proppatch` and `webdav_lockinfo` oracles compare XML parsing with
the pinned fork.
The `unicode_nfc` oracle compares 20,000 strings with the pinned Go normalizer.
