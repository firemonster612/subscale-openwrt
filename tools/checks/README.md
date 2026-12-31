# Build gates

Run `tools/dev make quick` while editing and `tools/dev make check` before handoff.
Both commands print PASS, FAIL or SKIP for each gate. `make check` totals the three
outcomes. Details are in `build/check-logs/`. A missing SDK skips the product build,
firmware ABI checks, cross-architecture units and package check. Use
`tools/dev make check CHECK_REQUIRE_NO_SKIPS=1` to fail when a gate skips.

`third_party/` holds unmodified vendor code and is excluded from format, tidy,
analyzer, structure/file-size, naming and dead-export checks. The corresponding
check scripts record the exclusions. Vendor objects still contribute references
to symbol checks of our glue. `lwip.py` checks the subset's checksums and can verify
the pinned release zip as documented in `third_party/lwip/README.md`.

- `structure.py` checks includes against `src/LAYERS`, private headers, `.c` includes, repeated includes,
  include cycles, banned APIs, shared magic constants, module tests, files over 500 lines
  (C under `src/` and `test/`, Go under `harness/` and `tools/`, Python under `tools/`)
  and the read-only netmap view (outside `src/netmap/`, netmap pointers are const and `struct netmap`'s
  fields are never named), and the opaque LocalAPI request (only the server files that
  `LOCALAPI_SERVER` in `structure.py` lists include `localapi_conn.h`, the one definition of
  `struct localapi_req`). Its `structure_text.py` sends hand-written character classes to
  `base/ascii.h`, hex alphabet literals to `base/hex.h`, and keeps `bool` out of the headers
  `public-headers.txt` lists. The script holds each rule's file lists and remedies. Ported
  `crypto_*` and generated root and NFC tables have permanent file-size exemptions.
  `.clang-format` keeps every statement, case and function body on its own lines, so the
  file and function limits cannot be met by squeezing code together.
  `tools/dev sh tools/checks/format.sh --fix` formats C, Go and shell in place and gives the
  files back to the repository's owner, where running a formatter in the root container
  directly would leave them owned by root. Function size,
  nesting, parameter counts and header hygiene use clang-tidy.
  A `__wrap_` stub under `test/` needs `WRAP_STUB(name);` from `test/support/wrap.h`, which
  makes the compiler check the stub's type against the function it replaces. Each unit's
  `WRAP_unit_*` row in `mk/unit.mk` must name the stubs it defines or includes.
  Tests follow their module's layers. The named integration programs have explicit
  extra dependencies. Headers in `src/<module>/` are private unless the module lists
  them in `tools/checks/public-headers.txt`. A new cross-module include needs a public
  interface and a permitted layer edge.
- `pipe_shared.py`, part of `make architecture`, keeps pointer fields out of the structs the
  bulk pipeline's threads share with the loop (`src/pipe/pipe_ring.h`, the send target and the
  lease), so a thread only ever holds copies. A lane's cipher and ring and a train's buffer in
  its own entry are the exceptions.
- `formal_sync.py`, also part of `make architecture`, fails when a file that a TLA+ model
  (`docs/formal/sync.json`) or CBMC proof (`tools/cbmc/sync.json`) covers has changed since that
  check last passed. Its message gives the command to run and how to record the new hashes.
- `headers.sh` compiles every source header alone with musl and warnings as errors, requires
  the include guard `SUBSCALE_<STEM>_H` under `src/` and `SUBSCALE_TEST_<STEM>_H` under
  `test/`, and rejects two headers with the same guard.
- `symbols.py` uses each named profile's GCC non-LTO product objects to check function
  prefixes and exports. A cross-object reference in any profile keeps an export live.
  Make unused functions static or remove them. Document deliberate test seams in
  `symbols.py` and remove stale entries. Objects are kept in `build/symbols/`.
- `budget.py` measures stripped `sos-aarch64` bytes, executable text, and each module's
  non-LTO aarch64 text and BSS. Text uses GNU size's Berkeley column, including read-only
  tables. It compares against committed `budget.txt`, including zero-byte budgets.
  Growth above 2% needs a budget update committed with the change, visible in review.
  `make size` always enforces `ROUTER_CEILING`, defined in `budget.py`, on the router
  profile's stripped bytes, excluding dynamic libraries.
  Without the SDK, it gates x86_64-musl text instead and explicitly skips SDK module budgets.
  `make budgets` selects the right measurements; rebaseline with
  `python3 -I tools/checks/budget.py sos-aarch64 --record` after building both binaries
  and `make budget-objects` with the SDK mounted.
- `make load-scenarios` runs the by-name scenarios the memory ceilings and helper threads rest on:
  `peers-1k`, `tun-bulk` with 300 known and 256 active peers, and `tun-bulk-path`.
- `make memory-everyday` gates the max tier's median `RssAnon` across three fresh
  musl runs at 5% above `memory-everyday.txt`. It reports `VmRSS` for max-build text
  residency. `make router-memory` gates the balanced tier's `RssAnon` and `VmRSS` the same
  way using `memory-everyday-balanced.txt`.
  Refresh either tier with `MEMORY_EVERYDAY_FLAGS=--record` on its make target.
  Any task may lower a row. Raise a row only in the commit that needs the growth and report its old and new values.
- `make link-smoke` links and calls the selected target's OpenSSL/libsodium/libzstd ABIs.
  For `TARGET=sos-aarch64`, `sdk-smoke.py` also checks interpreter and NEEDED entries,
  then runs the product and smoke binary with qemu against the firmware root-cascade.
- `openwrt_depends.py` checks the firmware profiles and balanced feed recipe against the
  product link flags and the package mapping used by `tools/ipk.sh`. It needs no SDK.
- `ipk.py` (`make ipk-check`) proves the opkg package that `tools/ipk.sh` packs against the
  firmware's stock tailscale package from the SDK: archive members and order, file set, modes,
  symlink, conffiles, keep list, maintainer scripts, Provides, UCI defaults and a version that
  upgrades the stock one. Depends must be the stock Depends plus the firmware package of every
  NEEDED library, found in the SDK's library packages. The packaged binary must be the one
  `make size` gates, its scripts pass `sh -n` and shellcheck, and `tailscaled --version` and
  `tailscale version` run under qemu against the firmware rootfs. `tools/dev` mounts the
  firmware's `bin/` read-only because the SDK's package directory links into it.
- `analyze.py` runs clang-tidy and GCC `-fanalyzer -Werror` on every source, counts the
  diagnostics per file and rule, and compares the counts with `tidy.json` and `analyzer.json`
  through `baseline.py`. A compile error fails the check outright. Logs in `build/tidy/` and
  `build/analyzer/` retain the full diagnostics and GCC ownership paths.
- `nfc_tables.sh` (`make check`) regenerates `src/base/utf8_nfc_tables.h` from the harness's
  pinned `golang.org/x/text` and fails if the committed header differs.
- `go.sh` runs `go_size.go` for function and method size in the harness, including tests
  and overlays, and `single_owner.py` for AST ownership rules.
  Like clang-tidy, it subtracts the opening brace's line number from the closing brace's
  line number. The limits are 100 body lines and six parameters. Lines stay within
  160 columns, a tab counting as four; generated files and lines whose
  excess lies inside a string literal (an embedded fixture) are exempt.
  It runs vet and the Go tests under `tools/`, plus vet and staticcheck on the harness
  with the same reference overlays as the oracle build. Formatting covers Go and shell
  under `tools/` and `test/`, and shellcheck covers the test scripts.
  It writes the overlay (`OVERLAY` in `mk/harness.mk`) into the container's reference
  tree, because staticcheck reads source files from disk, and removes the added files on exit. The nested `overlay/go.mod` excludes those
  upstream package fragments from the harness's `./...` package scan.
- `make sanitize` runs glibc GCC ASan/UBSan units and 500 cases of every oracle operation.
  UBSan failures halt immediately. LeakSanitizer is disabled because this container blocks
  its ptrace scan; address and undefined-behavior checking remain enabled.
- `tools/dev make tsan` is a separate long check. It builds instrumented glibc full and
  router clients and runs the bulk, peer churn and Taildrive scenarios one at a time
  at both `UTS_LEVEL=balanced` and `max`, with eight crypto helpers requested. The
  router omits Taildrive. Pipeline unit tests force missed deadlines. Instrumented
  RSS is recorded without applying product ceilings. Reports are kept under
  `build/tsan-<profile>.*`.

A unit test that skips any case prints a `SKIP` line, runs its remaining applicable cases,
and exits with status 77 if they pass. The unit gate logs all test output and reports SKIP
if any test skipped and the suite otherwise passed.

JSON baseline entries contain a measured count and a reason. A count must match exactly:
fixing an old violation also requires shrinking/removing its entry. The checker compares
working entries with the latest committed baseline, and the last two committed versions,
so committing an increased allowance does not make CI pass. `--record` writes measurements
for initial seeding or reviewing reductions; it cannot make increases pass the gate.
The `*-allowlists.json` baselines count the exceptions kept in the ownership
(`owner-allowlists.json`, every rule in `single_owner_rules.py`), structure and symbol rules.
Remove an allowance and shrink the corresponding count together. The history comparison reads
every `*-allowlists.json` as one table, so moving a rule between them is not growth.

A compiler/tool failure is never baselineable. Each entry's reason says why it stays: an
`analyzer.json` reason that does not explain a false positive marks open safety-audit work.

`feature_layout.py` (in `make features`) checks how a feature leaves the build (AGENTS.md,
"Feature tags"): no `UTS_OMIT_` condition among a function body's statements, no branch for
the omitted build in a `.c` file (stubs live in headers), no `.c` file guarded whole, and
`tools/featurefiles.txt` rows that match files, list no `.c` file guarding its own tag, and list
every file that defines a function its header stubs out under the tag or is named after a
listed file.

The rules in [single_owner_rules.py](single_owner_rules.py) keep shared calls, literals and
test fixtures in their owning modules. Each row lists the files it checks, the owner and
any exceptions, and what to use at new call sites. Architecture checks scan source and docs
without comments. The Go check uses the Go AST for imports, sleeps and scenario-name comparisons.
Delete an allowed entry when none of the files it names matches the rule. A glob stays
valid as long as at least one file it covers still matches.

Use `structure.py` for checks that depend on the C include graph or count against the
structure baseline. Use `single_owner_rules.py` for path-based ownership rules with
explicit owners.

The listed checks give concrete structural limits. Ownership of responsibilities, shallow
interfaces, feature envy, and choosing shared types still need code review; those semantic
judgments cannot be proved by line counts or symbol tables.

Run `tools/dev make prove-checks` after `make quick`. The proofs plant violations, require
the matching failure text, then restore the original files even on failure. They work in a
copy of the checkout under `build/prove` (`prove_tree.py`), so a check running beside them
never sees a plant, and a killed run leaves nothing in the source tree; the next run removes
the copy. A proof that cannot run here (no SDK, no git history) prints a `SKIP` line, and the
gate reports SKIP once the rest pass.
