#!/usr/bin/env python3
"""Inject and remove deliberate violations to prove each custom gate rejects them."""
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path[:0] = [str(Path(__file__).parent), str(Path(__file__).parents[1])]
from prove_owner_fixtures import GO_AST, IGNORED, OWNERS, STALE, ceiling
from prove_plants import C, PLANTED, feature_layout, go_ownership, structure
from prove_tree import MARK, fixture, red, report_red, scratch_checkout, unmark
from tables import profile_names

# The same object sets `make symbols` checks: every profile, and the desktop tier's pipeline.
symbol_manifests = [Path("build/symbols") / name / "objects.txt"
                    for name in [*profile_names("tools/profiles.txt"), "pipeline"]]
symbols = ["python3", "-I", "tools/checks/symbols.py", *map(str, symbol_manifests)]


def prove_planted(name):
    command, planted = PLANTED[name]
    for files, expected in planted:
        with ExitStack() as stack:
            for path, content in files.items():
                stack.enter_context(fixture(path, content))
            if expected is None:
                subprocess.run(command, check=True)
            else:
                red(name, command, expected)


def red_at_marks(name, command, path, marked, message):
    """Plant marked at path and expect message naming each line MARK ends."""
    content, lines = unmark(marked)
    with fixture(path, content):
        result = subprocess.run(command, capture_output=True, text=True)
        for line in lines:
            report_red(name, command, f"{message}: {path}:{line}", result)
    subprocess.run(command, check=True)


def prove_symbol(name):
    function = "wrong" if name == "naming" else "base_check_violation"
    manifest = symbol_manifests[0]
    with ExitStack() as stack:
        paths = ["src/base/check_violation.c"]
        code = [f"int {function}(void) {{ return 1; }}\n"]
        if name == "dead-export":
            paths.append("test/base/check_violation.c")
            code.append(f"int {function}(void);\nint main(void) {{ return {function}(); }}\n")
        objects = []
        for path, content in zip(paths, code):
            source = stack.enter_context(fixture(path, content))
            obj = manifest.parent / source.with_suffix(".o")
            obj.parent.mkdir(parents=True, exist_ok=True)
            stack.callback(obj.unlink, missing_ok=True)
            subprocess.run(["gcc", "-fno-lto", "-c", str(source), "-o", str(obj)], check=True)
            objects.append(str(obj))
        stack.enter_context(fixture(manifest, manifest.read_text() + "\n".join(objects) + "\n"))
        red(name, symbols, f"{name}: {paths[0]} {function}")
    subprocess.run(symbols, check=True)


def prove_route_policy(name):
    source = Path("src/localapi/localapi_routes.c")
    original = source.read_text()
    goroutines = '    {.path = "goroutines",\n'
    derpmap = '    {.path = "derpmap",\n'
    derp = derpmap + original.split(derpmap, 1)[1].split("},\n", 1)[0] + "},\n"
    # The second derpmap row is never dispatched, but every built row must be valid.
    plants = [
        ("     .write_methods = ANY,\n", "", "r->write_methods != 0"),
        ('     .denied = "goroutine dump access denied",\n', "",
         "r->write_methods == LOCALAPI_WRITE_NONE || r->denied"),
        (derp, derp + derp.replace("     .wrong_method = LOCALAPI_WRONG_WANT_GET,\n", ""),
         "r->wrong_method != LOCALAPI_WRONG_NONE"),
    ]
    for field, count in (("wrong_method", "WRONG"), ("header_hook", "HEADER"), ("body_kind", "BODY")):
        limit = f"LOCALAPI_{count}_COUNT"
        plants.append((goroutines, f"{goroutines}     .{field} = {limit},\n", f"r->{field} < {limit}"))

    unit = "build/x86_64-musl/unit_localapi_methods"
    # The scratch checkout starts with no objects.
    build = ["make", "-s", f"-j{len(os.sched_getaffinity(0))}", "TARGET=x86_64", "LIBC=musl", unit]
    command = ["sh", "-c", f"ulimit -c 0; exec {unit}"]
    for old, new, condition in plants:
        if old not in original:
            sys.exit(f"{name}: update the route fixture for {condition}.")
        with fixture(source, original.replace(old, new, 1)):
            subprocess.run(build, check=True)
            red(name, command, f"FAIL every_route_has_valid_policy: {condition}")
    subprocess.run(build, check=True)
    subprocess.run(command, check=True, capture_output=True)


def prove_acme_order_fields(name):
    red_at_marks(name, structure, "src/acme/check_violation.c", f"""#include "acme/acme_order.h"
struct planted_job {{ struct acme_order order; }};
void planted_order_write(struct planted_job *job, struct acme_order *alias)
{{
    job->order.account = NULL;{MARK}
    alias->authz[0][0] = 0;{MARK}
    ++alias->retries;{MARK}
}}
""", "acme-order-fields")


def prove_symbol_stale(name):
    path = Path("tools/checks/symbols.py")
    modified = path.read_text().replace('["vfmt", "write_all"', '["missing", "vfmt", "write_all"')
    modified = modified.replace("test_seams = {",
                                'test_seams = {\n    ("src/base/fmt.c", "missing"): "proof",')
    with fixture(path, modified):
        result = subprocess.run(symbols, capture_output=True, text=True)
        report_red(name, symbols, "shared base/fmt missing", result)
        report_red(name, symbols, "test seam src/base/fmt.c missing", result)
    subprocess.run(symbols, check=True)


def prove_module_tests(name):
    directory = Path("src/check_violation")
    directory.mkdir()
    try:
        red(name, structure, "module-tests: src/check_violation")
    finally:
        directory.rmdir()


def prove_smoke_trap(name):
    path = Path("packaging/openwrt/smoke-test.sh")
    source = path.read_text()
    command = ["sh", "test/packaging/smoke_test_check.sh"]
    for before, after in (('fail "test interrupted" >&3', 'fail "test interrupted"'),
                          ('restore "$?" >&3 2>&3', 'restore "$?" >&3')):
        with fixture(path, source.replace(before, after, 1)):
            red(name, command, "Redirect each trap command to saved fd 3")
    subprocess.run(command, check=True)


def prove_require_no_skips(name):
    runner = Path("tools/checks/run.sh").resolve()
    with TemporaryDirectory(dir="build") as directory:
        command = ["env", "CHECK_REQUIRE_NO_SKIPS=1", "sh", str(runner), "proof"]
        result = subprocess.run([*command, "--skip", "SDK absent"], cwd=directory,
                                capture_output=True, text=True)
        report_red(name, command, "SKIP proof (SDK absent)", result)
        subprocess.run([*command, "true"], cwd=directory, check=True)


def prove_budgets(name):
    sdk_cc = "/sdk/toolchain-aarch64_cortex-a53_gcc-14.4.0_musl/bin/aarch64-openwrt-linux-musl-gcc"
    if not Path(sdk_cc).exists():
        return "module budget proof: SDK absent; the size proof still runs."
    mode = "sos-aarch64"
    cc = sdk_cc
    obj = Path(f"build/budget/{mode}/src/base/check_violation.o")
    obj.parent.mkdir(parents=True, exist_ok=True)
    try:
        plant = 'void base_check_violation(void) { __asm__(".space 1048576"); }\n'
        with fixture(C, plant) as source:
            subprocess.run([cc, "-c", str(source), "-o", str(obj)], check=True)
            red(name, ["python3", "-I", "tools/checks/budget.py", mode], "base.text:")
    finally:
        obj.unlink(missing_ok=True)


def prove_size(name):
    planted = Path("build/sos-aarch64-size-violation")
    with fixture(planted / "build-profile", "balanced\n"), \
            fixture(planted / "subscaled", "x" * (ceiling + 1)) as binary:
        red(name, ["python3", "-I", "tools/checks/budget.py", "--size", str(binary)],
            "Over the balanced ceiling")


def prove_sdk_link(name):
    rootfs = "/sdk/target-aarch64_cortex-a53_musl/root-cascade"
    binary = Path("build/sos-aarch64/subscaled")
    if not binary.exists():
        return "sdk-link proof: build the product with the SDK mounted first."
    # Plant a wrong interpreter and a changed firmware SONAME in the product ELF.
    interpreter = b"/lib/ld-musl-aarch64.so.1"
    original = binary.read_bytes()
    with fixture("build/sdk-link-violation/subscaled", "") as bad:
        command = ["python3", "-I", "tools/checks/sdk-smoke.py", str(bad.parent), rootfs]
        bad.write_bytes(original.replace(interpreter, interpreter[:-1] + b"2"))
        red(name, command, "expected /lib/ld-musl-aarch64.so.1")
        bad.write_bytes(original.replace(b"libssl.so.3", b"libssl.so.4"))
        with fixture(str(bad.parent / "omit-tags"), binary.with_name("omit-tags").read_text()):
            red(name, command, "NEEDED")


def prove_feature_table_guard(name):
    red_at_marks(name, feature_layout, C, f"""static const int values[] = {{
#ifdef UTS_OMIT_SSH{MARK}
    1,
#endif
#ifndef UTS_OMIT_DNS
    2,
#else{MARK}
    3,
#endif
#if defined(OTHER)
    4,
#elif defined(UTS_OMIT_SSH){MARK}
    5,
#endif
#if defined(OTHER)
    6,
#elif !defined(UTS_OMIT_SSH)
    7,
#else{MARK}
    8,
#endif
}};
""", "stub")


def prove_test_function_size(name):
    with TemporaryDirectory(dir="build") as scratch:
        for item in ("tools", ".clang-tidy"):
            (Path(scratch) / item).symlink_to(Path.cwd() / item)
        path = "test/base/unit_check_size.c"
        command = ["python3", "-I", "tools/checks/analyze.py", "tidy"]
        with fixture(Path(scratch) / path, "void too_long(void)\n{\n" + "    (void)0;\n" * 101 + "}\n"):
            result = subprocess.run(command, cwd=scratch, capture_output=True, text=True)
            report_red(name, command, f"{path} [readability-function-size]", result)


def prove_feature_table(name):
    # A file added to a feature and not listed: named after a listed file, or defining a
    # function its header stubs out; a listed file guarding its own tag; a stale row.
    for path in ("src/ipn/ipn_cache_check_violation.c", "test/ipn/unit_ipn_cache_violation.c"):
        with fixture(path, "int ipn_cache_check_violation(void);\n"):
            red(name, feature_layout, f"table: {path} is named after ipn/ipn_cache.c")
    with fixture("src/base/check_violation.c", "void ipn_cache_clear(void)\n{\n}\n"):
        red(name, feature_layout, "table: src/base/check_violation.c defines ipn_cache_clear")
    branch = "#elif !defined(UTS_OMIT_SSH)\n"
    with fixture("src/base/check_violation.h", "#if defined(OTHER)\n" + branch
                 + "void base_bad(int first,\n              int second);\n#endif\n"):
        code = "void base_bad(int first, int second)\n{\n}\n"
        with fixture("src/base/check_violation.c", "#if defined(OTHER)\nint base_ok(void);\n"
                     + branch + code + "#endif\n"):
            subprocess.run(feature_layout, check=True)
        with fixture("src/base/check_violation.c", code):
            red(name, feature_layout, "table: src/base/check_violation.c defines base_bad")
    with fixture("src/base/check_violation.h",
                 "#ifdef BASE_WIDE\nstatic inline int base_pick(int x)\n{\n#else\n"
                 "static inline int base_pick(void)\n{\n#endif\n    return 0;\n}\n"
                 "#ifndef UTS_OMIT_SSH\nint base_after_both(void);\n#endif\n"):
        with fixture("src/base/check_violation.c", "int base_after_both(void)\n{\n    return 0;\n}\n"):
            red(name, feature_layout, "table: src/base/check_violation.c defines base_after_both")
    with fixture("src/base/check_violation.h",
                 "int base_common(void);\n#ifndef UTS_OMIT_SSH\n"
                 "static inline int ssh_helper(void)\n{\n    return base_common();\n}\n#endif\n"):
        with fixture("src/base/check_violation.c", "int base_common(void)\n{\n    return 0;\n}\n"):
            subprocess.run(feature_layout, check=True)
            print("GREEN feature-table: a guarded inline helper may call a shared function")
    with fixture("src/ssh/check_violation.c", "#ifndef UTS_OMIT_SSH\n#define SSH_BAD 1\n#endif\n"
                                              "int ssh_bad(void);\n"):
        red(name, feature_layout, "table: src/ssh/check_violation.c is listed under ssh")
    table = Path("tools/featurefiles.txt")
    with fixture(str(table), table.read_text() + "ssh: src/ssh/check_violation_missing.c\n"):
        red(name, feature_layout, "src/ssh/check_violation_missing.c matches no file")


def prove_baseline_stale(name):
    # An entry that nothing measures any more is stale. The plant is its own file, so the
    # proof does not depend on the real baselines still holding an entry.
    stale = {"deliberately stale exception": [1, "Remove this entry."]}
    with fixture("build/baseline-stale.json", json.dumps(stale)) as path:
        red(name, ["python3", "-I", "tools/checks/baseline.py", str(path)],
            "measured 0, baseline", "{}")


def prove_owner_view(name):
    table = Path("tools/checks/single_owner_rules.py")
    original = table.read_text()
    with fixture(table, original.replace("View.CLEAN", '"typo"', 1)):
        red(name, structure, "unknown rule view 'typo'")
    subprocess.run(structure, check=True)


def prove_owner_stale(name):
    table = Path("tools/checks/single_owner_rules.py")
    original = table.read_text()
    for rule, owner, entries in STALE:
        command = go_ownership if rule in GO_AST else structure
        planted = ", ".join(map(repr, (owner, *entries)))
        modified = original.replace(f'("{owner}",)', f"({planted})", 1)
        with ExitStack() as stack:
            stack.enter_context(fixture(table, modified))
            for path, content in entries.items():
                if content is not None:
                    stack.enter_context(fixture(path, content))
            result = subprocess.run(command, capture_output=True, text=True)
            for path in entries:
                report_red(name, command, f"single-owner {rule}: {path}: "
                           "Delete this stale allowed entry.", result)
        subprocess.run(command, check=True)
    print("GREEN single-owner after removing the stale entries")


def prove_baseline_growth(name):
    if not Path(".git").exists():
        return "baseline-growth proof: git history is unavailable in a source export."
    path = Path("tools/checks/structure.json")
    actual = json.loads(path.read_text())
    actual["deliberately added exception"] = [1, "Fix the new violation."]
    with fixture(str(path), json.dumps(actual)):
        red(name, ["python3", "-I", "tools/checks/baseline.py", str(path)],
            "baselines may only shrink", json.dumps(actual))


def prove_openwrt_depends(name):
    makefile = Path("packaging/openwrt/subscale/Makefile")
    command = ["env", "SDK=build/no-sdk", "python3", "-I", "tools/checks/openwrt_depends.py"]
    for recipe in (makefile, Path("packaging/openwrt/feed.mk.in")):
        with fixture(recipe, recipe.read_text().replace(" +libzstd", "", 1)):
            red(name, command, "balanced DEPENDS missing libzstd")
    subprocess.run(command, check=True)


def prove_allowlist_growth(name):
    table = Path("tools/checks/single_owner_rules.py")
    counts = Path("tools/checks/owner-allowlists.json")
    path = "src/app/check_violation.c"
    original = table.read_text()
    modified = original.replace('("src/proto/tls.c",)', f'("src/proto/tls.c", "{path}")', 1)
    actual = json.loads(counts.read_text())
    actual["05-tls-roots"][0] += 1
    with fixture(table, modified), fixture(path, 'void planted(void) { getenv("SSL_CERT_FILE"); }\n'):
        red(name, structure, "05-tls-roots: measured")
        if Path(".git").exists():
            with fixture(counts, json.dumps(actual)):
                red(name, structure, "05-tls-roots grew. Fix the violation; baselines may only shrink.")
    subprocess.run(structure, check=True)


@contextmanager
def ownership_plants(names):
    with ExitStack() as stack:
        paths = {}
        for name in names:
            location, snippet = OWNERS[name]
            snippet, lines = unmark(snippet)
            path = Path(location)
            if path.suffix:
                before = path.read_text() + "\n"
                snippet = before + snippet
                lines = [before.count("\n") + line for line in lines]
            else:
                ext = {"docs": "md", "harness": "go"}.get(path.parts[0], "c")
                path /= f"check_owner_{name[:2]}.{ext}"
            stack.enter_context(fixture(path, snippet + "\n"))
            paths[name] = path, lines
        if "39-scenario-name" in paths:
            stack.enter_context(fixture("harness/scenario/check_owner_name.go",
                                        'package scenario\nconst plantedScenarioName = "fr" + "esh"\n'))
        yield paths


def prove_ownership(names):
    for command, match in ((structure, set(OWNERS) - GO_AST), (go_ownership, GO_AST)):
        cases = [name for name in names if name in match]
        if not cases:
            continue
        with ownership_plants(cases) as paths:
            result = subprocess.run(command, capture_output=True, text=True)
            for name in cases:
                path, lines = paths[name]
                prefix = f"single-owner {name}: {path}:"
                for expected in [f"{prefix}{line}:" for line in lines] or [prefix]:
                    report_red(name, command, expected, result)
        with ExitStack() as stack:
            for path, content in IGNORED.items():
                stack.enter_context(fixture(path, content))
            subprocess.run(command, check=True)
        print(f"GREEN {len(cases)} single-owner rules after removing their plants")


PROOFS = {
    "layers": prove_planted,
    "internal": prove_planted,
    "mutable-extern": prove_planted,
    "lifecycle-check": prove_planted,
    "lifecycle-writer-scope": prove_planted,
    "fixture-writes": prove_planted,
    "c-include": prove_planted,
    "wrap-stub": prove_planted,
    "wrap-link": prove_planted,
    "file-size": prove_planted,
    "one-line": prove_planted,
    "smoke-trap-fd": prove_smoke_trap,
    "go-width": prove_planted,
    "headers": prove_planted,
    "banned": prove_planted,
    "magic": prove_planted,
    "ascii-class": prove_planted,
    "space-chain": prove_planted,
    "hex-alphabet": prove_planted,
    "public-bool": prove_planted,
    "enum-prefix": prove_planted,
    "serve-config-fields": prove_planted,
    "naming": prove_symbol,
    "module-tests": prove_module_tests,
    "dead-export": prove_symbol,
    "budgets": prove_budgets,
    "size": prove_size,
    "sdk-link": prove_sdk_link,
    "include-cycle": prove_planted,
    "duplicate-include": prove_planted,
    "baseline-stale": prove_baseline_stale,
    "owner-stale": prove_owner_stale,
    "owner-view": prove_owner_view,
    "baseline-growth": prove_baseline_growth,
    "allowlist-growth": prove_allowlist_growth,
    "openwrt-depends": prove_openwrt_depends,
    "suppression": prove_planted,
    "netmap-const": prove_planted,
    "netmap-internal": prove_planted,
    "acme-order-fields": prove_acme_order_fields,
    "localapi-opaque": prove_planted,
    "feature-body": prove_planted,
    "feature-stub": prove_planted,
    "feature-table-guard": prove_feature_table_guard,
    "feature-whole-file": prove_planted,
    "feature-table": prove_feature_table,
    "localapi-route-policy": prove_route_policy,
    "symbol-stale": prove_symbol_stale,
    "require-no-skips": prove_require_no_skips,
    "pipe-shared": prove_planted,
    "formal-sync": prove_planted,
    "duplicate-unit": prove_planted,
    "test-function-size": prove_test_function_size,
}

requested = sys.argv[1:] or [*PROOFS, *OWNERS]
for name in requested:
    if name not in OWNERS and name not in PROOFS:
        sys.exit(f"Unknown proof {name}. Choose a name from prove.py or omit the name to run all proofs.")
# A proof returns None, or the reason it could not run here; any skip exits 77, as a unit does.
skipped = []
with scratch_checkout():
    for name in requested:
        if name not in OWNERS and (reason := PROOFS[name](name)):
            print(f"SKIP {reason}")
            skipped.append(reason)
    prove_ownership([name for name in requested if name in OWNERS])
print("Finished the requested proofs.")
if skipped:
    sys.exit(77)
