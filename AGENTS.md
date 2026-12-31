# Subscale

A C reimplementation of the Tailscale client (`tailscaled` + `tailscale`) for small Linux devices
(OpenWrt, ARM, musl). It must behave exactly like Tailscale v1.104.7, the pinned reference.

## Hard limits

- Product: `sos-aarch64`, musl 1.2.6, GCC 14.4, dynamically linked against the SmartOS SDK. The
  SDK's package architecture is `aarch64_cortex-a53`; the test router has four Cortex-A73 cores
  at 1.8 GHz and 1 GiB of RAM. The limits below are for smaller devices than that one.
- Feature complete: every reference feature is implemented, including userspace networking.
  Optional features sit behind compile-time flags named after the reference's `ts_omit_*`
  feature tags (`make OMIT=ssh,netstack,...`), and an omitted feature behaves exactly like the
  reference built with the same tags. Three resource tiers preset features, table bounds and
  threads: `make PROFILE=eco|balanced|max` (`docs/TIERS.md`; `router` and `full` are old
  names of balanced and max). The max build has no hard size ceiling but stays as small as
  reasonably possible; the eco and balanced builds must fit their devices.
- Stripped binary size is reported for every tier. `make size` enforces the project owner's
  router limit for balanced at `ROUTER_CEILING` in `tools/checks/budget.py`, and eco's at
  `ECO_CEILING`, excluding shared libraries. Keep both builds within these limits and ask the
  owner before changing them. Without the SDK, `make size` reports `x86_64-musl` executable
  text and skips the gates.
- Prefer a library already on the firmware over our own code for new work (for example
  libzstd); never reimplement what a firmware library provides.
- Memory of a running daemon, checked by the harness on every scenario:
  - Anonymous RSS (`RssAnon`, peak over the run): at most 3 MiB, 2 MiB for eco. This is the RAM the daemon adds
    to the device: heap, stack, `.bss` and data pages it writes, including the copy-on-write data
    of shared libraries (libcrypto alone is about 452 KiB of it per process). Pages written to
    a memfd are RAM too; RssAnon leaves them out, so the harness adds them to it.
  - Total peak RSS (`VmHWM`) is capped at 6 MiB for eco, 8 MiB for balanced and 10 MiB for
    max. The harness runs statically linked x86_64-musl builds, where resident OpenSSL
    code and full-build features such as Serve, web assets and Taildrive count toward
    `VmHWM`. On the router, shared library text counts too and is already resident for
    other processes.
  - The everyday memory check gates median `RssAnon` for max and balanced and median
    `VmRSS` for balanced, with 5% headroom over the recorded budgets. The max build's
    everyday `VmRSS` tracks full-build text residency for information.
  - These ceilings are for the loads the scenarios run: up to 1,000 known peers with a few
    active, or 300 known with 256 active. Past that, memory grows with use, about 1.6 KiB per
    known peer and 2.7 KiB per peer with a live session (1,000 known and 256 active measured
    3.6 MiB). `make MAX_PEERS=n ACTIVE_PEERS=m` bounds both for a smaller device.
- Compiles warning-free for the aarch64 product and x86_64 musl/glibc tests.
- These are ceilings, not targets. Smaller is better: take any cheap size or memory win, and
  report the size and peak RSS change of every change you make in your task report, not in
  `docs/`.

## Two kinds of build

- **Faithful** (the `max` tier). It behaves exactly like the reference, with every feature
  built. Nothing project-specific goes into it.
- **Router-optimised** (the `eco` and `balanced` tiers). They omit features a router does not
  need and may switch on options the reference does not have, such as a kernel WireGuard data
  plane. These options are compile-time flags, off by default, with names that cannot be
  mistaken for a reference feature tag. With such a flag off, the binary contains none of its
  code.
- An optimisation that changes nothing a user or peer can observe belongs in both builds. One
  that does change observable behaviour is a flag, is documented in `docs/PARITY.md` as
  deliberate, and never becomes the default of the faithful build.
- A setting that trades size, memory or speed is a make switch: a tier presets it, a wrong value
  stops the build with a message, a value you give gets its own build directory, and
  `docs/BUILDING.md` lists it with its cost. An improvement with no cost gets no switch.

## Feature tags

- A feature's own source and test files are listed under its tag in `tools/featurefiles.txt`, and
  `make OMIT=<tag>` leaves them out. A new file for a feature gets a row there and holds no guard
  for its own tag.
- Code outside the feature calls it through the feature's header. The header declares the
  functions under `#ifndef UTS_OMIT_<TAG>` and defines stubs in the `#else` branch that do
  nothing or give the reference's "not available" answer (`src/cli/cli_qr.h` is a small one to
  copy). Stubs live in headers and nowhere else.
- Where a module's own output differs with a feature (a field it prints, a path it answers), a
  function body tests `UTS_HAS_<TAG>` from `src/base/feature.h`, as `src/netmap/exit_node.c`
  does. A function body never tests `UTS_OMIT_<TAG>`.
- Outside function bodies, `#ifndef UTS_OMIT_<TAG>` with no `#else` keeps out a table's rows
  (routes, flags, commands), struct fields, and in a shared `.c` file a definition only the
  feature uses.
- `make features` checks these rules.

## Where things are

- `src/<dir>/` holds one layer or subsystem. `docs/ARCHITECTURE.md` ("Layout") says what each
  owns, and `src/LAYERS` lists the directories each may include.
- `test/<dir>/` tests `src/<dir>/`, `harness/` holds the Go scenarios and oracle ops
  (`harness/README.md`), and `tools/checks/` the static checks (`tools/checks/README.md`).
- `docs/PARITY.md` indexes, per feature, each command's status and every deliberate difference
  in `docs/parity/`; `docs/ROADMAP.md` plans what is not built; `docs/ROUTER.md` covers the
  router package; `docs/TIERS.md` defines the eco, balanced and max tiers; `docs/formal/` holds
  the TLA+ models of `src/pipe/` that `make tla` checks.
- `Makefile` includes `mk/*.mk`: build, unit tests, harness, checks, omission builds, packaging,
  model checking.

## Cheap wins to use by default

- No stdio (`printf` family, `FILE`). Write with `write(2)` and our own small formatter.
- No locale, `qsort` callbacks over big arrays, or `getaddrinfo` in the daemon. Our own async resolver.
- Size buffers for what we actually carry, not the protocol's theoretical maximum. The MTU is
  1280, so a packet buffer is about 2 KiB, not 64 KiB. Frames bigger than the buffer are
  streamed past or dropped, never buffered. Report `sizeof` of every struct you add in your
  task report.
- The only exceptions are the data path's two 64 KiB batch buffers: magicsock's UDP buffer (`io`
  in magic_udp.c) and the TUN buffer (`buf` in tun.c). Both are live at once, so they cannot be
  one buffer. The pair holds up to 128 KiB of RSS. While a helper sends a direct UDP batch,
  the loop can fill 20 spare transmit slots (26,240 bytes). See docs/parity/data-path.md.
- Big buffers live in `.bss` and are touched only when used, so untouched pages cost no RSS.
- One shared buffer per job (the TLS record, HTTP/2 frame and JSON scratch can share one).
- Tables (CRC, HPACK, Huffman) as `const` so they stay in flash-backed text, not heap.

## Rules

- C11. Allowed libraries: libc, OpenSSL 3.5 libssl/libcrypto, libsodium, libzstd 1.5.7, and other libraries
  shipped on the SmartOS firmware when they replace code we would otherwise write. The firmware's
  OpenSSL lacks BLAKE2 (`OPENSSL_NO_BLAKE2`), so BLAKE2s stays our own. Initialise OpenSSL without
  loading the system config, which would load the legacy provider. Small BSD/MIT code may be
  vendored under `third_party/`. Code ported from Tailscale keeps its BSD-3-Clause notice.
- One multicall binary, `subscaled`. argv[0] `tailscale` runs the CLI, anything else runs the daemon.
- Memory: fixed budgets, no unbounded growth. Prefer static and caller-owned buffers. Every
  allocation has an upper bound you can name. OpenSSL owns heap state for TLS
  connections, a process-wide SSL_CTX/root store, one ChaCha20-Poly1305 context for
  the event loop and one per live crypto helper. TLS certificate messages are
  capped at TLS_BUFFER_SIZE, chains at X509_MAX_CHAIN, root stores at 256 anchors
  of at most X509_ROOT_SIZE bytes each, and BIOs at 2 KiB each way;
  live SSL objects are bounded by the control, DERP, and DoH connection pools.
- The event loop owns all state: keys, peers, counters, replay, filtering, ordering and sockets.
  Optional helper threads (`src/wg/wg_workers.c`) own nothing between calls. They seal or open
  one packet group inside `wg_crypt_group`, which returns only when the group is done, and one
  helper may send a direct UDP batch the TUN callback lent it. That send ends before the TUN
  callback returns; anywhere else `magic_assert_no_send` aborts if one is outstanding.
- The bulk pipeline (`src/pipe/`, at `balanced` and `max`, send only on routers) keeps threads past a callback, so its
  threads see only copies: each reads and writes only the ring entry it holds and its own lane,
  and `tools/checks/pipe_shared.py` rejects pointer fields in them. The reader and sender use
  pipeline-owned duplicates of the loop's UDP descriptors. `magic_assert_idle` drains before a
  socket closes and checks only active work. An abandoned thread closes its duplicates on exit.
  Otherwise only engine stop, `wg_close` and `pipe_stop` drain. `wg_lease_forget` drops a wiped
  keypair, and a missed thread deadline falls back to the synchronous path. A drain or retire
  never re-enters code that can drain (`pipe_enter` aborts in every build), so pipeline errors
  reach the loop as data after it returns.
  After deadline abandonment, a reader already past its stop check may consume and drop one
  train after the loop resumes reading.
- `UTS_LEVEL` picks the helper policy, and every level is one thread when idle; unset, the eco
  tier runs at `eco` and the others at `balanced` (`make LEVEL=` overrides). Under traffic
  `eco` stays one thread, `balanced` matches or beats the stock Go client on the
  same device in both directions on fewer cores, and `max` goes as fast as the machine allows.
  `UTS_CRYPTO_WORKERS=n` replaces any level's helper count, `eco` included.
- The Taildrive child (`subscaled serve-taildrive`, `src/drive/`) is its own process. Its poller
  thread owns the connection table and lends one socket at a time to a worker; each worker owns
  only its `drive_workers[i]` slot, and the shares are read-only. The mutex-guarded lock table in
  `drive_lock.c` is the only mutable state workers share.
- Flags, CLI output, LocalAPI, state file and wire formats match the reference byte for byte where
  the harness can observe them.
- Parity covers well-formed peers: what a real server, peer or user sends and sees. On malformed
  input we must be memory-safe and fail closed, but we do not copy Go's exact accept/reject set
  (case-insensitive JSON keys, chunk-extension accounting, duplicate-header precedence) unless a
  real implementation depends on it. Input from the LAN or the internet before authentication
  (UPnP, STUN, DNS, the plain-HTTP `/key` fetch) gets the strictest bounds checks.
- Never use the host's `/tmp`. The dev container sets `TMPDIR=/work/.cache/tmp`.

## Structure: what rots this codebase

Every change and every review checks for these. A design review that finds one names it.

- **God files and functions.** A file does one job. 500 lines is a hard limit (ported
  `crypto_*` and `x509_roots.h` excepted): split along a real seam before reaching
  it. A function stays within 100 lines, nesting depth 5 and 6 parameters, and is split
  sooner when it needs scrolling. The formatter puts every statement on its own line, so
  squeezing code cannot meet either limit.
- **Shotgun surgery and divergent change.** One feature touching many files, or one file changing
  for many unrelated features, means a missing module or a wrong seam.
- **Unclear boundaries.** `*_internal.h` stays inside its module. No reaching into another
  module's struct fields (feature envy); call its functions.
- **Shallow modules.** An interface nearly as big as its body, or functions that only forward,
  should be merged or deepened.
- **Coupling.** No include cycles. Headers include only what they use. Layers point down only.
- **State sprawl.** Mutable file-scope state is owned by one module and named for it.
- **Signatures.** More than ~5 parameters, boolean flag arguments, or the same group of values
  passed together: pass a struct or split the function.
- **Primitive obsession.** Use the shared types (`struct netaddr`, `struct netprefix`, keys)
  instead of raw byte arrays and loose family ints.
- **Duplication.** One definition per helper and per constant (MTU, limits, magic addresses).
- **Dead code and speculative generality.** Delete unused exports. Do not add hooks nobody calls.
- **Inconsistent conventions.** One error-return convention and one naming prefix per module.
- **Test rot.** Giant harness files, copied setup, tests that `#include` a `.c` file to reach
  internals, and modules with no test of their own.

## Commands

Run everything through the dev container: `tools/dev <cmd>`.
Run `git` on the host, not through `tools/dev`: the container mounts the repository's history read-only.

- `tools/dev make quick` while iterating: format, clang-tidy, architecture, header, shell, symbol and aarch64 budget checks and native unit tests.
- `tools/dev make unit MODULE=<name>` runs the native unit tests in `test/<name>/`.
- `tools/dev make check` before calling anything done: quick plus GCC analyzer, Go checks, every target, cross-unit tests, firmware library smoke checks, budgets, sanitizers, harness, oracle fuzzing and scenarios.
- `tools/dev make TARGET=sos-aarch64` builds the product. `tools/dev make size` gates its stripped bytes.
  The dev container mounts the SmartOS `staging_dir` named by `SUBSCALE_SDK` (no default; ask the
  owner for the path) read-only at `/sdk`; without it, SDK builds skip.
- Packaging: `tools/dev make ipk` packs the balanced tier (`PROFILE=eco` or `max` for the others) as the
  SmartOS opkg package in `build/ipk/<profile>/`; `tools/dev make ipk-check`, part of `make check`,
  proves it against the firmware's stock package. `packaging/openwrt/` holds the firmware-tree
  package and the device smoke test; docs/ROUTER.md explains both.
- Every rule's failure message says what to do instead; baselines only shrink, including removal of stale exceptions.
- Any task may shrink or delete stale entries in `tools/checks/*.json` for code it changed, and may
  raise a `tools/checks/budget.txt` row for growth it causes, in the same commit, listing old and
  new values in its report. The budget check reads `budget.txt` from `HEAD`, so commit the raise
  before running `make quick` or `make check`. Never add baseline entries or raise their counts:
  fix the code.

## Before handing a change over

- `tools/dev make check` passes. CI runs `make quick` and stock OpenWrt builds. Run the full gate locally.
- A change to a file listed in `docs/formal/sync.json` or `tools/cbmc/sync.json` updates its model or
  proof and reruns it; `make quick` fails until then. Fuzzers and unit tests do not replace either.
- A change to runtime behaviour or CLI output is driven for real with
  `.agents/skills/verify-subscale/SKILL.md`, and the same change updates its `features/`.
- A speed claim comes from that guide's `router-bench`, which alternates the builds within one run.

## Testing: how we prove it behaves the same

- **Scenarios** (`harness/`, Go). Each scenario starts Tailscale's own test control server and DERP
  in-process, runs nodes in network namespaces, drives them through the `tailscale` CLI, and writes a
  normalized transcript. `tsharness diff -scenario X` runs it with reference nodes and with ours and
  diffs the transcripts. Mixed runs (ours talking to the reference) catch interop bugs.
- **Oracle fuzzing.** `tsharness fuzz -op X` feeds random inputs to Tailscale's Go code and to
  `cprobe` (our C code) and compares outputs. Every parser, codec and crypto routine gets an op.
- **Headscale integration.** The optional nightly workflow runs Headscale's Docker suite nightly with
  Subscale clients. See `tools/headscale/README.md` to run a test locally or update the pin.
- **Bounded proofs.** `make cbmc`, a separate long check, model-checks pre-authentication
  parsers for memory safety on every input up to a stated length (`tools/cbmc/README.md`). A
  new parser of LAN or internet input before authentication gets a proof there.
- A new feature lands with the scenario or op that proves it.
- Unit tests assert with `CHECK` from `test/support/check.h` and print with `fd_printf`.
- A module's test-only entry points are `<m>_test_*` in `src/<m>/<m>_testing.h`, named only in
  `test/` and `src/<m>/` (copy `src/control/control_testing.h`).
- A fixture that builds a module's state is `test/<m>/<name>_fixture.h`, which other test
  directories include as `../<m>/<name>_fixture.h` (copy `test/magic/disco_peer_fixture.h`).
- A `--wrap` stub ends with `WRAP_STUB(name)`, and its test's wrap list is `WRAP_unit_<test>` in
  `mk/unit.mk` (copy `test/ipn/unit_ipn_ping.c`).
- A state with transitions follows `docs/ARCHITECTURE.md` "Lifecycles" (copy `src/derp/derpconn.c`).
