#!/usr/bin/env python3
"""Check source ownership, includes, bounds, APIs, constants, and module tests."""
from collections import Counter
from functools import cache
from pathlib import Path
import re
import subprocess
import sys

sys.path[:0] = [str(Path(__file__).parent), str(Path(__file__).parents[1])]
from allowlist import check_allowlists, check_baseline
from c_lifecycle import product_transitions
from c_source import ASSIGN, C_CONTINUED_TOKENS, blank_code, blank_comments, member_writes, typed_names
from single_owner import check, check_rule_allowlists
from single_owner_rules import PUBLIC_HEADERS
from structure_text import check_text_owners
from tables import read_table

# The formatter puts every statement on its own line, so this counts real code.
MAX_LINES = 500
layers = read_table("src/LAYERS", strict=True)

# Extra public dependencies of named integration programs. cprobe is built from
# all sources in test/probe; the other programs use only the named headers.
check_layers = {
    "test/probe": "acme base cli control crypto dns localapi netmap portmap proto proxy serve serveconfig ssh tka",
    "test/control/controlcheck.c": "ipn/ipn.h",
    "test/engine/profilecheck.c": "ipn/ipn.h",
    "test/ipn/unit_authkey_file_check.c": "cli/cli_up.h",
    "test/os/routercheck.c": "ipn/ipn.h",
    "test/portmap/portmapcheck.c": "magic/magicsock.h magic/netcheck.h",
    "test/proto/tlscheck.c": "base/loop.h dns/dns_doh.h dns/dns_fwd.h",
    "test/proto/tlsmemorycheck.c": "base/loop.h base/resolve.h control/control.h derp/derpconn.h",
}

LOCALAPI_SERVER = {"src/localapi/localapi.c", "src/localapi/localapi_accept.c", "src/localapi/localapi_ipnserver.c", "src/localapi/localapi_reply.c", "src/localapi/localapi_stream.c"}
banned = {
    "malloc": "use fixed or caller-owned storage", "calloc": "use fixed or caller-owned storage",
    "realloc": "use a bounded caller-owned buffer", "free": "use fixed or caller-owned storage",
    "aligned_alloc": "use fixed storage", "strdup": "copy into bounded caller-owned storage",
    "strndup": "copy into bounded caller-owned storage", "alloca": "use bounded fixed storage",
    "getaddrinfo": "use base/resolve.h asynchronously", "gethostbyname": "use base/resolve.h",
    "gethostbyname2": "use base/resolve.h", "system": "use execve with explicit arguments",
    "popen": "use a pipe and execve with explicit arguments",
    "strtod": "use a bounded protocol-specific parser", "strtol": "use parse_u64",
    "strtoll": "use parse_u64", "strtoul": "use parse_u64", "strtoull": "use parse_u64",
    "atoi": "use parse_u64", "atol": "use parse_u64", "atoll": "use parse_u64",
    "sprintf": "use fmt with an explicit capacity", "snprintf": "use fmt",
    "vsprintf": "use vfmt with an explicit capacity", "vsnprintf": "use vfmt",
    "strcpy": "check capacity then use memcpy", "strcat": "check capacity then use memcpy",
    "gets": "use read with an explicit capacity", "localtime": "use fmt_time",
    "localtime_r": "use fmt_time or fmt_time_local",
    "printf": "use fmt or fd_printf", "fprintf": "use fd_printf", "vprintf": "use vfmt",
    "vfprintf": "use vfmt and write_all", "puts": "use write_all", "fputs": "use write_all",
    "fopen": "use open/read/write/close", "fdopen": "use read/write",
    "fread": "use read", "fwrite": "use write_all", "fclose": "use close",
    "perror": "use log_printf", "scanf": "use a bounded protocol-specific parser",
    "sscanf": "use a bounded protocol-specific parser", "qsort": "use a small typed sort",
    "setlocale": "use locale-independent protocol helpers", "pthread_create": "use the event loop, or thread_start in base/thread.h for cipher helpers",
}
def acme_order_writes(code):
    names = set(re.findall(r"\bstruct\s+acme_order\b\s*"
                           r"(?:(?:const|volatile)\s+)*\*?\s*"
                           r"(?:(?:const|volatile)\s+)*(\w+)", code))
    if names:
        receiver = r"\b(?:" + "|".join(sorted(names)) + r")\b"
        index = r"(?:\s*\[[^\];]*\])*"
        field = receiver + index + rf"(?:\s*(?:->|\.)\s*\w+{index})+"
        yield from re.finditer(r"(?:\+\+|--)\s*" + field + "|" + field + ASSIGN, code)

def check_suppressions(name, text, add):
    for number, line in enumerate(text.splitlines(), 1):
        if re.search(r"\bNOLINT(?:NEXTLINE|BEGIN|END)?\b", line) and not re.search(
                r"NOLINT(?:NEXTLINE|BEGIN|END)?(?:\([^)]*\))?\s*(?::|--)\s*\S", line):
            add("suppression", f"{name}:{number}", 1, "Name the suppressed check and explain why: NOLINT(check) -- reason.")


def check_includes(path, clean, graph, add):
    name = path.as_posix()
    owner = path.parts[1]
    is_src = path.parts[0] == "src"
    allowed = layers.get(owner, [])
    if not is_src:
        allowed = [*allowed, *check_layers.get(name, check_layers.get(str(path.parent), "")).split()]
    if is_src and owner not in layers:
        add("layers", name, 1, "Declare this module's downward dependencies in src/LAYERS.")
    graph[name] = []
    includes = Counter(re.findall(r'^\s*#\s*include\s*["<]([^">]+)[">]', clean, re.M))
    for included, count in includes.items():
        edge = f"{name} -> {included}"
        if count > 1:
            add("duplicate-include", edge, count - 1, "Include each header once per file.")
        target = Path("src") / included
        if not target.exists():
            target = path.parent / included
        if target.exists():
            try:
                target = target.resolve().relative_to(Path.cwd())
            except ValueError:
                continue
            graph[name].append(target.as_posix())
        if included.endswith(".c"):
            add("c-include", edge, 1, "Test through a header's public interface; link the .c object.")
        if included.endswith("_internal.h") and target.parts[:2] not in (
                ("src", owner), ("test", owner)):
            add("internal", edge, 1, "Call the owning module's public interface instead.")
        if target.parts[:1] != ("src",):
            continue
        dependency = target.parts[1]
        public = PUBLIC_HEADERS.get(dependency, [])
        if dependency != owner and target.suffix == ".h" and target.name not in public:
            interface = f"{dependency}/{public[0]}" if public else f"the {dependency} module's entry point"
            add("internal", edge, 1, f"Use {interface} or expose a public interface in tools/checks/public-headers.txt.")
        permitted = (dependency == owner or "*" in allowed or dependency in allowed
                     or str(target.relative_to("src")) in allowed)
        if not permitted:
            add("layers", edge, 1, "Depend only on src/LAYERS entries; move the test or expose a lower-layer interface.")


def check_banned(path, clean, code, add):
    name = path.as_posix()
    owner = path.parts[1]
    if re.search(r'#\s*include\s*[<"]stdio\.h[>"]', clean):
        add("banned", name + " stdio.h", 1, "Use base/fmt.h and write(2), not stdio.")
    if re.search(r'\bFILE\b', code):
        add("banned", name + " FILE", len(re.findall(r'\bFILE\b', code)), "Use file descriptors and read/write.")
    calls = Counter(re.findall(r'\b([A-Za-z_]\w*)\s*\(', code))
    for api, remedy in banned.items():
        # Keep timezone conversion in the formatter, except for existing CLI display code.
        if api == "localtime_r" and (owner == "cli" or name == "src/base/fmt_time.c"):
            continue
        if api == "qsort" and owner == "cli":
            continue
        # base/thread.c is the one place that starts a thread.
        if api == "pthread_create" and name == "src/base/thread.c":
            continue
        # SSH resolves in a disposable child after switching to the authenticated UID.
        if api == "getaddrinfo" and name == "src/ssh/ssh_fwd_socket.c":
            continue
        if calls[api]:
            add("banned", name + " " + api, calls[api], remedy.capitalize() + ".")


def check_constants(name, clean, code, add):
    if name == "src/tailcfg/tailcfg.h":
        return
    for literal in ("100.100.100.100", "fd7a:115c:a1e0::53"):
        count = len(re.findall(re.escape(literal), clean))
        if count:
            add("magic", name + " " + literal, count, "Use the shared constant from tailcfg/tailcfg.h.")
    # Every current 1280 is an MTU. Deliberately conservative for future uses:
    # express unrelated values as a named constant with a reviewed exception.
    count = len(re.findall(r'\b1280\b', code))
    if count:
        add("magic", name + " MTU 1280", count, "Use the shared MTU constant from tailcfg/tailcfg.h.")


def check_netmap(name, code, add):
    # The netmap is a read-only view that only netmap/ writes (like Go's NodeView). Outside it,
    # every netmap pointer is const, and struct netmap's arena fields are never named.
    mutable = re.findall(r'(?<!const )\bstruct\s+(?:netmap|nm_\w+)\s*\*', code)
    if mutable:
        add("netmap-const", name, len(mutable), "Take const struct netmap/nm_* pointers; only src/netmap/ writes the netmap.")
    maps = set(re.findall(r'\bstruct\s+netmap\s*\*?\s*(?:const\s+)?(\w+)', code))
    fields = [m for v in maps for m in re.findall(rf'\b{v}\s*(?:\.|->)\s*\w+', code)]
    if fields:
        add("netmap-internal", name, len(fields), "Use netmap_* accessors in netmap/netmap.h; struct netmap's fields are its arena internals.")


def check_acme_order(name, text, clean, code, add):
    if name != "src/acme/acme_order.c" and "acme_order" in clean:
        for write in acme_order_writes(code):
            line = text.count("\n", 0, write.start()) + 1
            add("acme-order-fields", f"{name}:{line}", 1,
                "Change the order through the acme_order functions in acme/acme_order.h.")


def check_localapi(name, clean, code, add):
    # LocalAPI handlers hold the request opaquely, so the many endpoints still to come cannot
    # reach into connections: only localapi_conn.h defines it, and only the server's files
    # include that header.
    if name not in LOCALAPI_SERVER:
        defines = re.findall(r'\bstruct\s+localapi_req\s*\{', code)
        includes = re.findall(r'^\s*#\s*include\s*"(?:[^"]*/)?localapi_conn\.h"', clean, re.M)
        if (defines and name != "src/localapi/localapi_conn.h") or includes:
            add("localapi-opaque", name, len(defines) + len(includes), "Use the request accessors and replies in localapi_internal.h; only the server's files (LOCALAPI_SERVER) see struct localapi_req.")


def check_identity(name, code, add):
    # Who a source is (LocalBackend.WhoIs) is the node owning that exact address, never the
    # owner of a route the address falls in: a route lookup there would let a subnet's
    # hosts act as the subnet router.
    if name.startswith(("src/peerapi/", "src/ssh/", "src/serve/")) or name == "src/localapi/localapi_identity.c":
        count = len(re.findall(r'\bengine_peer_for_ip\s*\(', code))
        if count:
            add("identity", name, count, "Identify a source with netmap_source_node (netmap/netmap.h), the exact address owner; engine_peer_for_ip also matches routes and is for routing.")


def check_wrap_stubs(name, code, add):
    # An ld --wrap stub links whatever its signature; WRAP_STUB makes the compiler compare it
    # with the function it replaces.
    stubs = re.findall(r"^[^\s#][^;{}]*\b__wrap_(\w+)\s*\([^;{}]*\)\s*\{", code, re.M)
    for stub in stubs:
        if not re.search(rf"\bWRAP_STUB\(\s*{stub}\s*\)", code):
            add("wrap-stub", f"{name} __wrap_{stub}", 1, f"Write WRAP_STUB({stub}); after the stub (test/support/wrap.h), so the compiler checks it against {stub}.")
    return stubs


def unit_wrap_rows():
    # Let make expand aliases such as IPN_TKA_WRAP and join continued lines.
    recipe = ("list-wrap-rows: ; @printf '%s\\n' "
              "$(foreach row,$(filter WRAP_unit_%,$(.VARIABLES)),'$(row) $($(row))')")
    result = subprocess.run(
        ["make", "-s", "-rR", "--no-print-directory", "-f", "mk/unit.mk",
         "--eval", recipe, "list-wrap-rows"],
        check=True, capture_output=True, text=True,
    )
    fields = (line.split() for line in result.stdout.splitlines() if line.strip())
    return {row: set(names) for row, *names in fields}


def check_unit_wraps(graph, stubs, add):
    rows = unit_wrap_rows()
    for unit in sorted(Path("test").glob("*/unit_*.c")):
        row = "WRAP_" + unit.stem
        wanted = rows.get(row, set())
        pending, seen = [unit.as_posix()], set()
        while pending:
            source = pending.pop()
            if source in seen:
                continue
            seen.add(source)
            for name in sorted(set(stubs.get(source, ())) - wanted):
                add("wrap-link", f"{unit} __wrap_{name}", 1,
                    f"Add {name} to {row} in mk/unit.mk so the linker uses the stub in {source}.")
            pending.extend(target for target in graph.get(source, ()) if target.startswith("test/"))


def check_file_size(path, text, add):
    generated = {"x509_roots.h", "utf8_nfc_tables.h"}
    if path.parts[0] == "src" and (path.name.startswith("crypto_") or path.name in generated):
        return
    lines = len(text.splitlines())
    if lines > MAX_LINES:
        remedy = {
            "harness": f"Split this Go file by responsibility to stay within {MAX_LINES} lines.",
            "tools": f"Split this tool by responsibility to stay within {MAX_LINES} lines.",
        }.get(path.parts[0],
              f"Split at an ownership seam to stay within {MAX_LINES} lines; shrink the baseline when shortening legacy files.")
        add("file-size", path.as_posix(), lines, remedy)


ENUM_BODY = re.compile(r"\benum(?:\s+\w+)?\s*\{")
NESTING_TOKENS = re.compile(r"[(){},\[\]]")
DIRECTIVES = re.compile(r"^[ \t]*\#[^\n]*(?:(?<=\\)\n[^\n]*)*", re.M)
SERVE_FIELDS_HEADER = Path("src/serveconfig/serve_config.h")


def comma_terms(code, start=0):
    depth = 0
    for token in NESTING_TOKENS.finditer(code, start):
        value = token[0]
        if value == "}" and depth == 0:
            yield code[start:token.start()]
            return
        if value == "," and depth == 0:
            yield code[start:token.start()]
            start = token.end()
        elif value in ("(", "{", "["):
            depth += 1
        elif value in (")", "}", "]"):
            depth -= 1
    yield code[start:]


# Other prefixes a header may use: Linux's own constants keep the names its documentation uses,
# and one metric is a METRIC_.
EXTRA_ENUM_PREFIXES = {
    Path("src/metrics/metrics.h"): ("METRIC_",),
    Path("src/base/netlink.h"): ("NLMSG_", "NLM_F_", "RTM_", "FRA_", "FR_ACT_", "RTPROT_", "RT_TABLE_",
                                 "RTN_", "IFA_", "IFLA_", "RTA_", "NLA_F_", "RTMGRP_"),
    Path("src/os/netfilter_nft_internal.h"): ("NFNL_", "NFTA_", "NLA_", "NF_"),
}


def enum_prefixes(path):
    """A header's enumerators carry its directory's name or a word of its own name."""
    words = [path.parts[1]] + [w for w in path.stem.split("_") if w not in ("internal", "testing")]
    return tuple(dict.fromkeys(word.upper() + "_" for word in words if len(word) > 1))


def unprefixed_enums(path, code):
    prefixes = enum_prefixes(path) + EXTRA_ENUM_PREFIXES.get(path, ())
    code = DIRECTIVES.sub("", code)
    for enum in ENUM_BODY.finditer(code):
        for term in comma_terms(code, enum.end()):
            # A call expands to a list macro's names, which the macro given to it prefixes.
            name = re.match(r"\s*([A-Za-z_]\w*)\b(?!\s*\()", term)
            if name and not name[1].startswith(prefixes):
                yield name[1]


def check_c_conventions(sources, args):
    violations = {}
    field_literals = set(re.findall(r'^#define SERVE_FIELD_\w+\s+("[^"]+")',
                                    SERVE_FIELDS_HEADER.read_text(), re.M))
    for path in sources:
        if path.parts[0] != "src":
            continue
        if path.suffix == ".h":
            count = sum(1 for _ in unprefixed_enums(path, blank_code(path.read_text())))
            if count:
                choices = " or ".join(enum_prefixes(path))
                violations[f"enum-prefix: {path}"] = [
                    count, f"Prefix enumerators in this header with {choices}."]
        # These files work with ServeConfig. Names such as Services also occur in Hostinfo, and
        # cli_serve_feature.c reads the Text of control's feature reply.
        if (path not in (SERVE_FIELDS_HEADER, Path("src/cli/cli_serve_feature.c")) and
                (path.parts[1] in ("serve", "serveconfig") or
                 re.match(r"(?:cli|ipn|localapi)_serve\b|cli_serve_", path.stem))):
            count = sum(token[0] in field_literals
                        for token in C_CONTINUED_TOKENS.finditer(path.read_text()))
            if count:
                violations[f"serve-config-fields: {path}"] = [
                    count, "Use the SERVE_FIELD_* names in src/serveconfig/serve_config.h."]
    return check_baseline("c-conventions", violations, args)


def mutable_externs(code):
    for decl in re.finditer(r"\bextern\s+([^;{}]+);", DIRECTIVES.sub("", code)):
        base_const = False
        for i, part in enumerate(comma_terms(decl[1])):
            declarator = re.sub(r"\[[^\]]*\]", "", part)
            pointer = re.search(r"\(\s*(\*[^()]*)\)\s*\(", declarator)
            if pointer:
                declarator = pointer[1]
            elif "(" in declarator:
                continue
            name = re.search(r"\b([A-Za-z_]\w*)\s*$", declarator)
            if not name:
                continue
            qualifier = declarator[:name.start()].split("*")
            if i == 0:
                base_const = "const" in qualifier[0].split()
            const = "const" in qualifier[-1].split() if len(qualifier) > 1 else base_const
            if not const:
                yield name[1]


def check_mutable_externs(sources):
    remedy = "Keep mutable storage in its owning .c file and expose an accessor in its header."
    counts = Counter(f"{path} {name}"
                     for path in sources if path.parts[0] == "src" and path.name.endswith("_internal.h")
                     for name in mutable_externs(blank_code(path.read_text())))
    return check_baseline("extern-objects", {key: [count, remedy] for key, count in counts.items()})


def check_lifecycle_checks():
    remedy = "Call lifecycle_check from base/lifecycle.h with the successor table before changing state."
    missing = {f"lifecycle-check: {state.path} {state.name}": [1, remedy]
               for state in product_transitions() if not state.checked}
    return check_baseline("lifecycle-check", missing)


@cache
def defined_structs(module):
    return {tag for path in (Path("src") / module).glob("*.[ch]")
            for tag in re.findall(r"\bstruct\s+(\w+)\s*\{", blank_code(path.read_text()))}


def check_fixture_writes(sources):
    issues = {}
    for path in sources:
        if path.parts[0] != "test":
            continue
        module = path.parts[1]
        types = {"path"} if module == "magic" else set()
        if path.name.endswith("_fixture.h"):
            types |= defined_structs(module)
        if not types:
            continue
        code = blank_code(path.read_text())
        count = sum(1 for _ in member_writes(code, typed_names(code, types)))
        if count:
            issues[f"fixture-writes: {path}"] = [
                count, f"Set up {module} through its interfaces or add a {module}_test_* helper "
                f"in src/{module}/{module}_testing.h."]
    return check_baseline("fixture-writes", issues)


def check_module_tests(add):
    for module in sorted(p for p in Path("src").iterdir() if p.is_dir()):
        tests = Path("test") / module.name
        if not any(p.name.startswith("unit_") or p.name.endswith("check.c")
                   for p in tests.glob("*.c")):
            add("module-tests", str(module), 1, "Add a test/<module>/unit_*.c or *check.c for this module's public behavior.")


def check_include_cycles(graph, add):
    # Canonical cycles avoid reporting one cycle once per starting header.
    cycles = set()

    def visit(node, stack):
        if node in stack:
            cycle = stack[stack.index(node):]
            rotations = [tuple(cycle[i:] + cycle[:i]) for i in range(len(cycle))]
            cycles.add(min(rotations))
            return
        for neighbor in graph.get(node, []):
            visit(neighbor, stack + [node])

    for node in graph:
        visit(node, [])
    for cycle in cycles:
        add("include-cycle", " -> ".join(cycle), 1, "Move shared declarations into a lower-layer header and remove the include cycle.")


def check_source(path, graph, stubs, add):
    name = path.as_posix()
    text = path.read_text()
    clean = blank_comments(text)
    code = blank_code(text)
    check_suppressions(name, text, add)
    check_includes(path, clean, graph, add)
    if path.parts[0] == "src":
        check_banned(path, clean, code, add)
        check_constants(name, clean, code, add)
        check_text_owners(path, clean, code, layers, PUBLIC_HEADERS, add)
    else:
        stubs[name] = check_wrap_stubs(name, code, add)
    if path.parts[1] != "netmap":
        check_netmap(name, code, add)
    check_acme_order(name, text, clean, code, add)
    check_localapi(name, clean, code, add)
    check_identity(name, code, add)
    check_file_size(path, text, add)


def main():
    violations, graph, stubs = {}, {}, {}

    def add(rule, key, count, remedy):
        violations[f"{rule}: {key}"] = [count, remedy]

    # third_party/ is unmodified upstream code.
    sources = sorted(p for root in ("src", "test") for p in Path(root).rglob("*")
                     if p.suffix in (".c", ".h"))
    go_sources = sorted(Path("harness").rglob("*.go"))
    tool_sources = sorted(p for p in Path("tools").rglob("*")
                          if p.suffix in (".py", ".go") and p.is_file())
    for path in sources:
        check_source(path, graph, stubs, add)
    for path in [*go_sources, *tool_sources]:
        check_file_size(path, path.read_text(), add)
    check_module_tests(add)
    check_include_cycles(graph, add)
    check_unit_wraps(graph, stubs, add)
    owner_failed = check(sources, go_sources)
    baseline_status = check_baseline("structure", violations, sys.argv[1:])
    structure_allowlists = check_allowlists("structure", {
        "test-integration-dependencies": sum(len(row.split()) for row in check_layers.values()),
        "localapi-server-files": len(LOCALAPI_SERVER),
    })
    owner_allowlists = check_rule_allowlists()
    conventions = check_c_conventions(sources, sys.argv[1:])
    externs = check_mutable_externs(sources)
    lifecycle_checks = check_lifecycle_checks()
    fixture_writes = check_fixture_writes(sources)
    return (baseline_status or owner_failed or structure_allowlists or owner_allowlists or
            conventions or externs or lifecycle_checks or fixture_writes)


if __name__ == "__main__":
    sys.exit(main())
