# Architecture

One multicall binary with one `epoll` loop and optional WireGuard cipher helpers. Every module owns
fixed-size state and exposes plain functions. The packet path allocates only when a helper starts:
at most `WG_CRYPTO_WORKERS` cipher contexts and 64 KiB stacks, freed when the helpers stop.

## Build

Run builds and checks through `tools/dev`. It mounts the checkout at `/work` and the SmartOS
SDK (the firmware's `staging_dir`) read-only at `/sdk`. `SUBSCALE_SDK` names the SDK
directory on the host; when it is unset, `tools/dev` prints a note and SDK builds skip.
An explicitly configured path must exist. The firmware source tree is never writable from the
container.

- `make TARGET=sos-aarch64` produces `build/sos-aarch64/subscaled`. It uses the SDK's
  `aarch64-openwrt-linux-musl-` GCC 14.4 toolchain and `target-aarch64_cortex-a53_musl`
  sysroot, Cortex-A53 instructions, `-Os` (`-O2` for the checksum and packet splitting and merging
  loops), LTO, section garbage collection and stripping.
  The interpreter is `/lib/ld-musl-aarch64.so.1`. The dynamic dependencies are libc and the
  firmware libraries `LDLIBS` in `mk/build.mk` names, plus libz unless `qrcodes` is omitted.
  `tools/checks/sdk-smoke.py` checks the product's `NEEDED` entries against that set and the
  firmware's library versions against the pins in `tools/Dockerfile`.
- `make TARGET=x86_64 LIBC=musl` builds self-contained harness binaries, linked against the
  checksum-pinned static archives `tools/Dockerfile` builds against musl 1.2.6.
  `LIBC=glibc` links Debian's shared libraries, including for ASan/UBSan.
- `make all-targets` builds both x86_64 variants and the SDK product. Each has a library ABI
  smoke program. The SDK smoke check asserts ELF interpreter/NEEDED entries and runs the
  daemon's `--version` and smoke program under `qemu-aarch64 -L <root-cascade>`.
  Cross-unit tests use the same firmware rootfs. Generic aarch64 static targets and ARMHF
  targets were removed to avoid building another crypto dependency set for unused devices.
- `make OMIT=ssh,taildrop` and `make PROFILE=eco` leave features out (see Feature flags and
  `docs/TIERS.md`). A variant builds into `build/<target>-<profile or tags>/`, for example
  `build/sos-aarch64-balanced/`, and skips `cprobe`.
- `make size` reports the stripped product bytes of every tier in `tools/profiles.txt`, and
  gates balanced at `ROUTER_CEILING` and eco at `ECO_CEILING` in `tools/checks/budget.py`,
  excluding shared libraries. Without the SDK, product builds and cross-unit tests print SKIP, and size uses
  x86_64-musl text. `make budgets` records one `<target>-<profile>.binary` row per profile.
  Module text/BSS budgets are the full build's and use separate non-LTO aarch64 objects from
  the SDK compiler. Without it, module budgets skip explicitly. The primary budget record is
  SmartOS.
- `make quick` is the editing gate. `make check` adds every build, firmware loading, analyzer,
  sanitizers, oracle fuzzing, network scenarios and the feature-flag checks. Budget updates are
  reviewed in the same commit as growth, and comparisons use the committed record.

## Feature flags

`OMIT` takes the reference's `ts_omit_` tag names. `tools/featuretags.txt` is generated from the
pinned `feature/featuretags/featuretags.go` and lists every tag with the tags it requires;
`tools/features.py` rejects unknown tags and also omits every tag that requires an omitted one,
as the reference declares, except for the project's SSH override in `tools/features.py`.
SSH in TUN mode uses conn's kernel backend and the port-22 rewrite, so omitting netstack
keeps SSH; SSH needs c2n only for `/ssh/usernames` and route advertisement only for the HA
`/echo` probe, so omitting c2n keeps both without those handlers. Other reference dependencies still apply. `tools/profiles.txt` names tag sets for `PROFILE`: `full` omits
nothing, and `router` is tuned against the size gate. Each omitted tag defines
`UTS_OMIT_<TAG>`.

An omitted feature behaves like the reference built with the same tags. The router's SSH
scenarios instead use the full reference, since the reference cannot keep SSH without netstack
or c2n.
The remaining router omit scenarios use the reference's original dependency closure:

- **CLI.** `docs/cli-omit.json` holds, per tag, what the reference built with that tag removes
  from or changes in the command tree. `tools/cli-docs.py` applies it when it generates a
  variant's catalogue, so help, `--json-docs` and unknown-command errors match.
- **Code.** A feature is cut at its module boundary (AGENTS.md, "Feature tags"):
  `tools/featurefiles.txt` lists the source and test files each tag leaves out; the feature's
  header declares what callers use under `#ifndef UTS_OMIT_<TAG>` and gives inline stubs in its
  `#else` branch (`portmap.h`, `router.h`, `netfilter.h`, `engine_ssh.h`, `control.h`'s cache
  calls, the put functions in `peerapi_internal.h`); a module whose own output differs with a
  feature tests `UTS_HAS_<TAG>` (`base/feature.h`), as the reference tests `buildfeatures.Has*`;
  and one registration row sits under `#ifndef UTS_OMIT_<TAG>`: `CLI_COMMANDS_*` groups in
  `cli_commands.h`, LocalAPI rows in `localapi_routes.c`, PeerAPI paths in `peerapi_routes.c`,
  the daemon's flag table (its `--help` drops the blocks of flags the table lacks), and the
  `struct ipn_service` rows in `daemon.c` through which ipn drives taildrop, SSH and PeerAPI.
  No function body tests `UTS_OMIT_<TAG>`.

`OMIT=udptransport` leaves magicsock's UDP sockets unopened on startup and rebind, suppresses
advertised endpoints and UDP discovery, and sends peer traffic only through DERP. The tag's
existing dependency closure also removes NAT traversal and port mapping.

`tools/profiles.txt` names the router profile's tags with the reason for each, and
`docs/ROUTER.md` summarises what the router leaves out. `clientmetrics` alone does not build in
the reference, so it has no CLI patch.

Checks: `make features` (in `quick`) checks every `UTS_OMIT_` macro and `featurefiles.txt` row
names a known tag, and `tools/checks/feature_layout.py` checks the layout rules above: no tag in
a function body, no stub branch in a `.c` file, no `.c` file guarded whole, and a table that
lists every file a feature owns. `make omit-builds` checks the tag table and CLI patches against the
reference and builds one x86_64-musl variant per distinct single-tag effect. `make
PROFILE=balanced omit-scenarios` builds the reference with the same `-tags` into
`build/ref-balanced/` and compares daemon `--help` and the up-status, whois-wait and cli-docs
scenarios (`OMIT_SCENARIOS` overrides the list); `make check` runs one such comparison per
name in `OMIT_PROFILES` in `mk/checks.mk` (`check-omit-<name>`).

Cryptography uses OpenSSL EVP and libsodium behind the existing crypto API. BLAKE2s and
HMAC-BLAKE2s retain their fixed-storage implementation because the firmware disables BLAKE2.
OpenSSL initialization skips openssl.cnf so the router cannot activate the legacy provider.
ChaCha20-Poly1305 seal and WireGuard's one-pass open come from OpenSSL: on the product's CPU
the firmware's libsodium 1.0.20 has only scalar ChaCha20 and Poly1305, and OpenSSL has NEON
assembler (2.3 times faster for a 1,420-byte packet on the router, and faster at 64 bytes).
The event loop shares one cipher context across sessions. Each live WireGuard helper has its
own context, allocated by the loop when the helper starts. The open that writes nothing on failure (Noise handshakes and the control channel)
and XChaCha20-Poly1305 stay on libsodium. Two hand-run programs measure a device: full builds
make `build/<target>/bench_crypto` (AEAD, NaCl box, BLAKE2s and X25519 per operation) and
`bench_system` (loopback UDP per datagram with and without batching and UDP_SEGMENT/UDP_GRO,
memcpy, clock_gettime, the CPU). Both print markdown tables and change nothing on the host.
TLS uses libssl with bounded memory BIOs behind the same sans-IO API.

The kernel-TUN data path batches UDP as the reference's `net/batching` does. When TUN is
readable the engine reads up to 48 packets, encrypting each in its own transmit slot of
magicsock's batch buffer; magicsock queues the UDP copy (DERP copies go at once) and
`magic_flush` sends the batch at the end of the pass: per address in order of first
appearance, runs of equal-size datagrams (a shorter last one allowed) share one message with
`UDP_SEGMENT`, and all messages of a family go in one `sendmmsg` system call. Any immediate
UDP send, a path change for a queued peer, or a receive flushes the queue first, so
WireGuard's counters reach the wire in order. Receives enable `UDP_GRO` and split each train
at its segment size before the usual STUN, disco, Geneve and WireGuard classification.
`TS_DEBUG_DISABLE_UDP_GSO`/`TS_DEBUG_DISABLE_UDP_GRO` and the `disable-udp-gso`,
`disable-udp-gro` and `never-gso-equal-tail` node attributes work as in the reference, and an
`EIO` from a segmented send turns segmentation off for that socket. The `gro` feature tag is
something else: in the reference it removes netstack's GRO, the TUN device's GRO settings
(`tstun.SetLinkFeaturesPostUp` and its control knobs) and `set-udp-gro-forwarding`'s ethtool
change (ours: `src/os/udp_gro.c`). The reference builds UDP batching whatever the tags, and
so do we. `src/base/udp_batch.c` builds the
messages and reads the trains; `src/magic/magic_udp.c` owns the queue and the policy.

## Layout

`src/` has one directory per layer or subsystem. Files include each other as `"dir/name.h"`
(the build passes `-Isrc`). `src/LAYERS` lists, for each directory, the directories it may include.

| Directory | Owns |
| --- | --- |
| `base/` | Byte helpers, formatter, calendar, UTF-8, the build's version, flag parsing, IP addresses and prefixes, OS entropy, event loop, sockets, netlink, async resolver |
| `crypto/` | Primitives, nacl box, signatures, X.509 and the root store, and what the private keys of `base/key.h` make |
| `health/` | The Warnable registry: one X-macro row per Warnable in `health_ids.h`, and the state every layer above pushes with `health_set` and `health_clear` |
| `proto/` | Sans-IO protocol codecs: JSON, zstd, HPACK, HTTP/1.1, HTTP/2, Noise, ts2021, TLS, DERP, disco, STUN, SSH wire and key exchange, packets, GSO/GRO |
| `tailcfg/` | Tailscale-wide wire constants that control, magicsock, the engine and DNS share: the capability version, endpoints, the MTU, Quad100 |
| `metrics/` | The fixed diagnostic counters and the registry of uploaded client metrics, exported as Prometheus text and as logtail's metric deltas |
| `serveconfig/` | The Serve configuration (ipn.ServeConfig): bounded JSON views, canonical encoding and update validation |
| `prefs/` | The preferences (ipn.Prefs and MaskedPrefs): the struct, its defaults, the JSON codec, merging and validation, and the netfilter mode |
| `netmap/` | The network map: streaming MapResponses into two caller-owned arenas, deltas, the read-only views of nodes, DNS, DERP, SSH and grant policy, and exit node suggestion |
| `outproxy/` | Environment proxy selection, forward request heads, and HTTP CONNECT over TCP or TLS |
| `httpc/` | One outbound HTTP/1.1 exchange with a public server, for log uploads and ACME: lookup, dial, TLS, request, response |
| `control/` | Control client: key fetch, register, login, map poll |
| `acme/` | One bounded ACME issuance job, the certificate store and cache |
| `wg/` | WireGuard data plane |
| `portmap/` | UPnP IGD, NAT-PMP, PCP |
| `filter/` | ACL packet filter and connection tracking |
| `relay/` | Peer relay server: endpoints, binds, Geneve forwarding, candidate discovery |
| `derp/` | One DERP client connection (dial, TLS, HTTP upgrade, frames) and the DERP diagnostics' TLS, captive-portal and STUN probes |
| `magic/` | magicsock: endpoints, disco, the DERP regions it connects to, netcheck, the peer relay client; hands relay allocation requests to `relay/` |
| `os/` | TUN device, routes and rules, netfilter |
| `netstack/` | Userspace networking on lwIP: interfaces, packet I/O, the heap budget |
| `conn/` | Caller-owned listeners and nonblocking streams over the kernel or netstack |
| `conn25/` | App connector configuration, per-app DNS authorization and transit IP registrations |
| `proxy/` | Outbound SOCKS5 and HTTP proxies on the daemon's user dial path |
| `httpfile/` | HTTP file validators, byte ranges and media types |
| `drive/` | Taildrive child process, loopback HTTP and WebDAV file operations |
| `serve/` | Serve and Funnel: listeners, connection pool, HTTP, files, TLS |
| `dns/` | MagicDNS, forwarder, OS DNS configuration |
| `pipe/` | The bulk pipeline for a direct peer's packets, through wg's leases. Router builds have a send ring. Desktop builds also have a receive ring |
| `engine/` | Wires wg, magic, pipe, filter, os, dns and netstack into the data path |
| `peerapi/` | TUN-bound PeerAPI HTTP listeners, caller authorization and exit DNS |
| `ssh/` | Tailscale SSH server: listeners, policy, auth, sessions, host keys |
| `taildrop/` | Bounded file storage, filename rules and file-sharing grants |
| `tka/` | Tailnet lock's key authority: AUM CBOR, the AUM chain and its directory store, node key signatures, their JSON forms, making and signing changes, and the disablement KDF |
| `logtail/` | Log uploads: the log ID file, the 64 KiB RAM ring of envelopes, zstd bodies and their POST; live listeners (logtap) |
| `netlog/` | Data-plane audit streams, bounded flow windows and record encoding |
| `doctor/` | `bugreport --diagnose`'s checks: permissions, route table, ethtool, resolvers on Tailscale addresses |
| `ipn/` | Backend state machine, profiles, state file |
| `localapi/` | LocalAPI over the unix socket |
| `cli/` | `tailscale` command and its output formats |
| `app/` | `main` and daemon startup |

Tests mirror this: `test/<dir>/unit_<name>.c` and `test/<dir>/<name>check.c` test `src/<dir>/`,
and build to flat `build/<target>-<libc>/unit_<name>` and `<name>check`. `test/probe/` holds
`cprobe` and its oracle ops, `test/testdata/` data files (state files the reference wrote, SSH
keys), and `test/<dir>/<name>_fixture.h` the fixtures that build a module's state.

## Memory

Every scenario checks each of our daemons against two ceilings: peak `RssAnon` at most
3 MiB and `VmHWM` at most 8 MiB. The harness samples `/proc/PID/status` immediately after
launch, every 50 ms during the run, and once at the end. It retains the largest `RssAnon`
seen, even when a transient allocation has been freed. `VmHWM` is the kernel's total RSS
high-water mark; it includes shared library text. Neither ceiling depends on whether the
binary or its libraries are linked statically or dynamically.

`RssAnon` counts heap, stack, touched `.bss` and copy-on-write library data. It represents
the daemon's added RAM cost, while other processes may already keep shared library text
resident. The harness also reports current private RSS from `smaps_rollup`, the sum of
`Private_Clean` and `Private_Dirty`, without a separate ceiling. Measurements stay outside
transcript comparisons. Missing or malformed memory fields fail the scenario.

- Packet buffers: MTU is 1280. A small fixed ring, no 64 KB buffers, except the data path's
  two 64 KiB batch buffers: magicsock's (`src/magic/magic_udp.c`, 48 transmit slots or a
  UDP_GRO receive train) and the TUN frame buffer (`src/os/tun.c`, a virtio-net frame being
  split or the packets queued for one coalesced write). `AGENTS.md` says why they cannot be
  one. Bulk sends can use 20 additional transmit slots while a helper owns the first group.
  Their pages count only once traffic reaches them.
- Tailnet lock's disablement KDF needs 16 MiB for about a second. The daemon runs it in a
  short-lived forked child (`src/ipn/ipn_tka_kdf.c`), so it never counts against the daemon.
- Logs: `log_printf` lines wait for upload in a 64 KiB RAM ring, never on flash, and go out in
  16 KiB bodies compressed in the idle TLS record buffer. None of it is touched while logging
  is off, which is how the harness runs every other scenario.
- Peers: the netmap reserves `NETMAP_PEER_BYTES` per peer for `NETMAP_MAX_PEERS` peers
  (`src/netmap/netmap.h`, `make MAX_PEERS=n`), split into two banks: the published map and the
  one being staged, which a new poll session needs. Only touched pages count. Each active peer
  (256 at once by default, `make ACTIVE_PEERS=n`) takes a WireGuard session and a magicsock
  path; the pools are handed out in slot order, so the unused reserve stays untouched.
  [Peer limit](parity/peers.md#peer-limit) and [Active peers](parity/peers.md#active-peers) have
  the bounds and their measurements.
- Untouched `.bss` costs nothing, so never `memset` a large struct at startup: that alone made
  control's 556 KB of buffers resident before login.
- TLS and HTTP/2 use 16 KB records and frames, one each way per connection. Advertise small HTTP/2
  windows.
- The netmap is parsed as a stream straight into the peer table. Raw JSON is never held whole.
- zstd is the main risk. Each map response is one zstd frame, and the reference decodes it whole
  (limit 1 GiB, `control/controlclient/direct.go`). A single-segment frame's window is the whole
  message. Decode streaming into the JSON tokenizer with a 256 KiB window cap. A frame that needs
  more is a large-tailnet case: report it as a health warning and redial with `Compress: ""`.
  This is the one deliberate wire difference, and it only appears past the cap.
  The adapter dynamically links the firmware's libzstd 1.5.7, caps its context with
  `ZSTD_d_windowLogMax=18`, and frees it after each frame or canceled connection.
  CLI help uses the same adapter with a 32 KiB window, daemon help with 4 KiB.
  Each feed drains output through a 4 KiB stack buffer into its sink. libzstd owns
  the bounded history and block workspace, measured by `ZSTD_sizeof_DCtx` at
  751416 bytes on sos-aarch64 and 751400 bytes on x86_64 for the full 256 KiB
  window. The adapter state is 24 bytes.
  Native musl tests link a static 1.5.7 build, while glibc tests use Debian's library.

## Daemon core

**Sans-IO protocol modules.** The codecs in `proto/` (`zstd`, `json`, `hpack`, `h2`, `http1`,
`noise`, `ts2021`, `ctrlconn`, `tls`, `derp`, `disco`, `stun`, `ssh_wire` and the rest) and
the WireGuard protocol in `wg/` take bytes through a feed call
and emit bytes through a write callback. Magicsock may lend one prepared direct UDP batch
and its socket fd to a WireGuard helper for the send syscall.

**Event loop (`loop`).** One `epoll` set and one sorted timer list. Owners embed the handles:

```c
struct loop_fd    { int fd; uint32_t events; void (*cb)(struct loop_fd *, uint32_t revents); };
struct loop_timer { uint64_t when; void (*cb)(struct loop_timer *); struct loop_timer *next; };
```

Callbacks recover their owner with `container_of`. No registration tables and no heap.

**Streams.** A connection is a chain of sans-IO layers over one fd, built by its owner:
control is `tcp → http1 upgrade → ts2021 → h2`, DERP is `tcp → tls → http1 upgrade → derp`.
The owner's fd callback reads into its one buffer and feeds the bottom layer. Each layer's write
callback feeds the next layer down, and the bottom one writes the fd.

**Lifecycles.** A state enum has one writer, `<name>_enter`, which is `static` when one file
writes the state. Beside the writer, in its `.c` file, a `static const` `<name>_successors[]`
table has one row per state with a `TO` bit for each state it may step to; that table is the
diagram. Rows are `uint16_t`, or `uint32_t` for more than 16 states (the ACME order). The writer
calls `lifecycle_check` from `src/base/lifecycle.h` before it writes, which aborts on a step the
table lacks. A flag that only changes with the state belongs in the enum; a flag independent of
it stays beside the state, and its comment names its one writer. Rule 56 in
`tools/checks/single_owner_rules.py` finds every `*_enter` writer and rejects a write to its state
field anywhere else, and the `lifecycle-check` rule rejects a `*_enter` writer that does not call
`lifecycle_check`. See `src/derp/derpconn.c`, `src/portmap/portmap.c` and `src/magic/magic_derp.c`.

**Modules and who calls whom.** Arrows point from caller to callee. Nothing calls upward: lower
modules report through a callback struct their caller hands them at init.

```
cli ──(unix socket, HTTP/1.1)──▶ localapi ──▶ ipn ──▶ control ──▶ netmap
                                              │                  (peer table, DNS, filter, DERP map)
                                              └──▶ engine (wg, magic, tun, router, filter, dns)
```

- `ipn` owns the state machine (`NoState`, `NeedsLogin`, `Starting`, `Running`, ...), prefs,
  profiles and the state file. The state file uses the reference's format, so a node can move
  between `tailscaled` and ours with its keys.
- `control` mirrors `controlclient.Auto`: fetch key, dial, register, map poll, backoff. It reports
  login URLs, netmap changes and errors to `ipn` through callbacks.
- `netmap` parses MapResponses (full and delta) straight from the token stream into fixed tables.
  Strings go in one bounded arena.
- `localapi` is a route table (`localapi_routes.c`: path, methods, write permission, handler)
  over an HTTP server (`localapi.c`, `localapi_reply.c`). Handlers live in area files and see an
  opaque request through `localapi_internal.h`: query, body, JSON replies, deferred replies and
  one stream API. `status` is a stream pulled as the client drains it; the IPN bus
  (`watch-ipn-bus`) is an open-ended stream pulled from the watcher's queue
  (`localapi_bus_queue.c`), into which `ipn` notifications are published.

**Two interop properties the harness checks.** Our CLI must drive the reference daemon, and the
reference CLI must drive ours. Both talk LocalAPI, so either mismatch shows up as a CLI diff.

## Ported from Tailscale (reference paths in /src/tailscale)

`control/controlclient`, `control/controlbase` (Noise), `wgengine/magicsock`, `disco`, `derp`,
`net/netcheck`, `net/portmapper`, `wgengine/filter`, `net/dns`, `ipn/ipnlocal`, `ipn/localapi`,
`cmd/tailscale/cli`, `ssh/tailssh`, `tka`. Read the Go before writing the C. The Go is the spec.

## Userspace networking

`src/netstack/` plays the reference's gVisor netstack on lwIP, vendored unmodified under
`third_party/lwip/` (`VERSION` names its release, tag, commit and checksum). Configuration and
hooks live in `src/netstack/lwipopts.h` and `lwip_hooks.h`. lwIP runs its `NO_SYS` raw API on
the event loop. With `MEMP_MEM_MALLOC`, every PCB, segment and pbuf comes from one `.bss` heap
of `MEM_SIZE` bytes whose pages are touched only as used; static pools would be resident from
the start, because `memp_init` writes every element. `src/netstack/netstack_budget.c` divides
that heap so ACKs and each connection's next in-order segment always fit, and frees
out-of-order segments and then TIME_WAIT PCBs before it refuses a packet. TIME_WAIT follows
gVisor ([Netstack](parity/data-path.md#netstack-lwip-heap-time_wait-udp-buffers-and-socks5)).

The engine hands an inbound packet that passed the filter to netstack when
`engine_netstack_wants` matches it, and writes the rest to the TUN. Services do not call lwIP:
they listen and dial through `src/conn/` (`conn.h`), one stream API over the kernel or lwIP.
`conn` is always built; `OMIT=netstack` drops `src/netstack/` and leaves `conn` kernel-only, and
`--tun=userspace-networking` then fails with the reference's message.

## LocalAPI dial bounds

Dial planning resolves within the request's existing storage and the resolver's four-job
limit. Destinations outside Tailscale routes return `Dial-Self: true` without reserving a
relay, including when all relays are busy. TCP and UDP use the same four-relay pool.
A non-root UID can hold at most two relays; slot zero is reserved for root across all UIDs.
At those fixed limits a peer dial returns 503; caller-owned dials still return their normal
planning response. The reference has no relay cap, so this is a deliberate resource bound.
