#!/usr/bin/env python3
"""The violations prove.py plants for the rules whose proofs are uniform, and the checkers that
must reject them."""

from pathlib import Path
import re

structure = ["python3", "-I", "tools/checks/structure.py"]
go_size = ["go", "run", "tools/checks/go_size.go", "tools/checks/go_sources.go"]
go_ownership = ["python3", "-I", "tools/checks/single_owner.py"]
feature_layout = ["python3", "-I", "tools/checks/feature_layout.py"]
format_check = ["sh", "tools/checks/format.sh"]
headers = ["sh", "tools/checks/headers.sh"]
pipe_shared = ["python3", "-I", "tools/checks/pipe_shared.py"]
formal_sync = ["python3", "-I", "tools/checks/formal_sync.py"]

# Rules proved by planting files: each rule's checker, then its plants in order. A plant is the
# files it writes and the text the checker's rejection must contain; a plant expecting None
# must pass, which proves the files, or no files at all, are clean.
C, H = "src/base/check_violation.c", "src/base/check_violation.h"
GO = "harness/check_violation.go"
GO_TESTDATA = "harness/check/testdata/check_violation.go"
PROBE_C, ENGINE_C, DNS_C = "test/probe/check_violation.c", "src/engine/check_violation.c", \
    "src/dns/check_violation.c"
WRAP_STUB = "int __wrap_check_violation(void)\n{\n    return 0;\n}\n"
CYCLE_A, CYCLE_B = "src/base/check_violation_a.h", "src/base/check_violation_b.h"
INTERNAL_H = "src/base/check_violation_internal.h"
BASE_FIXTURE = "test/base/check_violation_fixture.h"
MAGIC_TEST = "test/magic/check_violation.c"
PORTMAP_PROBE = "src/portmap/review_phase_probe.c"
ENTER = ("enum base_phase { BASE_PHASE_READY };\n"
         "struct base_state { enum base_phase phase; };\n"
         "void base_enter(struct base_state *s, enum base_phase next)\n"
         "{\n    %s    s->phase = next;\n}\n")
CHECK_TRANSITION = "lifecycle_check(successors, s->phase, next);\n"
# The public header list with H added to base's row.
PUBLIC_LIST = "tools/checks/public-headers.txt"
# The pipeline's ring header with a pointer into loop state in a ring entry.
RING_H = "src/pipe/pipe_ring.h"
RING_WITH_POINTER = Path(RING_H).read_text().replace(
    "struct pipe_tx_entry {\n", "struct pipe_tx_entry {\n    const struct wg_peer *peer;\n", 1)
PUBLIC_WITH_H = re.sub(r"^(base:.*)$", r"\1 check_violation.h", Path(PUBLIC_LIST).read_text(),
                       count=1, flags=re.M)
PLANTED = {
    "layers": (structure, [
        ({C: '#include "cli/cli.h"\n'}, f"layers: {C}"),
        ({"test/base/extra_check.c": '#include "cli/cli.h"\n'}, "layers: test/base/extra_check.c"),
        ({PROBE_C: '#include "engine/engine.h"\n'}, f"layers: {PROBE_C}"),
        ({}, None),
    ]),
    "internal": (structure, [
        ({PROBE_C: '#include "magic/magic_internal.h"\n'}, f"internal: {PROBE_C}"),
        ({ENGINE_C: '#include "magic/magic_relay.h"\n'}, "Use magic/magicsock.h"),
        ({}, None),
    ]),
    "mutable-extern": (structure, [
        ({INTERNAL_H: "extern const int *base_planted;\n"},
         f"{INTERNAL_H} base_planted: measured 1, baseline 0"),
        ({INTERNAL_H: "extern const int base_const, *const base_pointer;\n"
                      "extern int base_function(void);\n"}, None),
    ]),
    "lifecycle-check": (structure, [
        ({C: ENTER % "// lifecycle_check(successors, s->phase, next);\n"},
         f"lifecycle-check: {C} base_enter: measured 1, baseline 0"),
        ({C: ENTER % CHECK_TRANSITION}, None),
    ]),
    "lifecycle-writer-scope": (structure, [
        ({C: ENTER % CHECK_TRANSITION + "void base_bad(struct base_state *s)\n"
                                        "{\n    s->phase = BASE_PHASE_READY;\n}\n"},
         f"single-owner 56-lifecycle-writes: {C}"),
        ({PORTMAP_PROBE: '#include "portmap/portmap_internal.h"\n'
                         'void portmap_review_phase_probe(struct loop_fd *io)\n'
                         '{\n    container_of(io, struct portmap_state, io)->phase = PORTMAP_IDLE;\n}\n'},
         f"single-owner 56-lifecycle-writes: {PORTMAP_PROBE}:4:"),
        ({C: ENTER % CHECK_TRANSITION}, None),
    ]),
    "fixture-writes": (structure, [
        ({BASE_FIXTURE: "void bad(struct loop_timer *t) { t->when = 1; }\n"},
         f"fixture-writes: {BASE_FIXTURE}: measured 1, baseline 0"),
        ({MAGIC_TEST: "void bad(struct path *p) { p->last_used = 1; }\n"},
         f"fixture-writes: {MAGIC_TEST}: measured 1, baseline 0"),
        ({BASE_FIXTURE: "void good(struct fake_timer *t) { t->when = 1; }\n"}, None),
    ]),
    "c-include": (structure, [({PROBE_C: '#include "proto/json.c"\n'}, f"c-include: {PROBE_C}")]),
    "wrap-stub": (structure, [
        ({"test/base/check_violation.c": WRAP_STUB},
         "wrap-stub: test/base/check_violation.c __wrap_check_violation"),
        ({"test/base/check_violation.c": WRAP_STUB + "WRAP_STUB(check_violation);\n"}, None),
    ]),
    "wrap-link": (structure, [
        ({"test/base/unit_check_violation.c": '#include "../support/check_wrap_violation.h"\n',
          "test/support/check_wrap_violation.h": WRAP_STUB + "WRAP_STUB(check_violation);\n"},
         "wrap-link: test/base/unit_check_violation.c __wrap_check_violation"),
        ({}, None),
    ]),
    "file-size": (structure, [
        ({C: "/* split this file */\n" * 501}, f"file-size: {C}"),
        ({GO: "package main\n" + "// split this file\n" * 500}, f"file-size: {GO}"),
        ({"tools/checks/check_violation.py": "# split this file\n" * 501},
         "file-size: tools/checks/check_violation.py"),
        ({"tools/checks/check_violation.go": "package main\n" + "// split this file\n" * 500},
         "file-size: tools/checks/check_violation.go"),
        ({}, None),
    ]),
    # Squeezing statements onto one line would let files dodge the size limits.
    "one-line": (format_check, [
        ({C: "int base_bad(int x)\n{\n    if (x) return 1;\n    return 0;\n}\n"}, C),
    ]),
    # A wide code line fails; the same width inside a string literal is an embedded fixture.
    "go-width": (go_size, [
        ({GO: "package main\n\nvar wide = []int{" + ", ".join(["1000"] * 40) + "}\n"},
         f"{GO}:3: line is"),
        ({GO: "package main\n\nconst wide = \"" + "x" * 200 + "\"\n"}, None),
        ({GO_TESTDATA: "package main\n\n// " + "x" * 200 + "\n"}, f"{GO_TESTDATA}:3: line is"),
    ]),
    "headers": (headers, [
        ({H: "struct check_violation { missing_type field; };\n"}, "make it compile alone"),
        ({"test/base/check_violation.h": "#ifndef SUBSCALE_TEST_CHECK_H\n"
          "#define SUBSCALE_TEST_CHECK_H\n#endif\n"},
         "#ifndef SUBSCALE_TEST_CHECK_VIOLATION_H"),
        # Stems repeat across test/ directories, so a well-named guard can still collide.
        ({"test/base/check.h": "#ifndef SUBSCALE_TEST_CHECK_H\n"
          "#define SUBSCALE_TEST_CHECK_H\n#endif\n"}, "SUBSCALE_TEST_CHECK_H: test/"),
    ]),
    "banned": (structure, [
        ({C: "void base_bad(void) { malloc(1); }\n"}, f"banned: {C} malloc"),
    ]),
    "magic": (structure, [
        ({C: f"#define BAD {literal}\n"}, f"magic: {C}")
        for literal in ('"100.100.100.100"', '"fd7a:115c:a1e0::53"', "1280")
    ]),
    "ascii-class": (structure, [
        ({C: "int base_bad(char c)\n{\n    return c >= '0' && c <= '9';\n}\n"},
         "Use the ascii_* class tests in base/ascii.h."),
        ({}, None),
    ]),
    # The helper M7's review found passing in proto, then the tab first.
    "space-chain": (structure, [
        ({"src/proto/check_violation.c":
          "int proto_bad(char c)\n{\n    return c == ' ' || c == '\\t';\n}\n"},
         "Use ascii_is_blank, ascii_is_json_space or ascii_is_space from base/ascii.h."),
        ({C: "int base_bad(const char *s)\n{\n"
          "    return *s == '\\t' || *s == '\\r' || *s == ' ';\n}\n"},
         f"space-chain: {C}"),
        ({}, None),
    ]),
    "hex-alphabet": (structure, [
        ({C: 'const char base_digits[] = "0123456789abcdef";\n'},
         "Use hex_lower or hex_upper from base/hex.h."),
        ({}, None),
    ]),
    "public-bool": (structure, [
        ({H: "#include <stdbool.h>\nbool base_bad(void);\n", PUBLIC_LIST: PUBLIC_WITH_H},
         f"public-bool: {H}: measured 2, baseline 0"),
        ({H: "#include <stdbool.h>\nbool base_bad(void);\n"}, None),
        ({H: "int base_good(void);\n", PUBLIC_LIST: PUBLIC_WITH_H}, None),
    ]),
    "enum-prefix": (structure, [
        ({H: "enum base_planted { BASE_OK = (1 + 2), WRONG_NAME };"},
         f"enum-prefix: {H}: measured 1, baseline 0"),
        ({H: "enum base_planted { BASE_FIRST, BASE_LAST };\n"}, None),
    ]),
    "serve-config-fields": (structure, [
        ({"src/serve/check_violation.c": 'const char field[] = "Foreground";\n'},
         "serve-config-fields: src/serve/check_violation.c: measured 1, baseline 0"),
        ({"src/serve/check_violation.c": "const char field[] = SERVE_FIELD_FOREGROUND;\n"}, None),
    ]),
    "include-cycle": (structure, [
        ({CYCLE_A: '#include "base/check_violation_b.h"\n',
          CYCLE_B: '#include "base/check_violation_a.h"\n'}, "include-cycle:"),
    ]),
    "duplicate-include": (structure, [
        ({C: '#include "base/fmt.h"\n' * 2}, f"duplicate-include: {C} -> base/fmt.h"),
    ]),
    "suppression": (structure, [({C: "// NOLINT\n"}, f"suppression: {C}")]),
    "netmap-const": (structure, [
        ({DNS_C: "void dns_bad(struct nm_node *n) { n->next = 0; }\n"}, f"netmap-const: {DNS_C}"),
    ]),
    "netmap-internal": (structure, [
        ({DNS_C: "int dns_bad(const struct netmap *m) { return m->active; }\n"},
         f"netmap-internal: {DNS_C}"),
    ]),
    "localapi-opaque": (structure, [
        ({"src/localapi/check_violation.c": content},
         "localapi-opaque: src/localapi/check_violation.c")
        for content in ('#include "localapi/localapi_conn.h"\n',
                        "struct localapi_req { int fd; };\n")
    ]),
    "feature-body": (feature_layout, [
        ({path: "static inline void base_bad(void)\n{\n#ifndef UTS_OMIT_SSH\n"
                "    base_x();\n#endif\n}\n"}, f"body: {path}:3")
        for path in (C, H)
    ]),
    "feature-stub": (feature_layout, [
        ({C: "#ifndef UTS_OMIT_SSH\nint base_bad(void);\n#else\nint base_stub(void);\n#endif\n"
             "int base_ok(void);\n"}, f"stub: {C}:3"),
    ]),
    "feature-whole-file": (feature_layout, [
        ({C: '#include "base/log.h"\n#ifndef UTS_OMIT_SSH\nint base_bad(void);\n#endif\n'},
         f"whole-file: {C}"),
        ({C: "#if defined(OTHER)\n#elif !defined(UTS_OMIT_SSH)\nint base_bad(void);\n#endif\n"},
         f"whole-file: {C}"),
    ]),
    "pipe-shared": (pipe_shared, [
        ({RING_H: RING_WITH_POINTER}, f"pipe-shared: {RING_H}: struct pipe_tx_entry field peer"),
    ]),
    "formal-sync": (formal_sync, [
        ({RING_H: RING_WITH_POINTER}, f"formal-sync: {RING_H} changed since PipeTx last passed"),
        ({"src/proto/stun.c": ""}, "formal-sync: src/proto/stun.c changed since stun last passed"),
        ({}, None),
    ]),
    "duplicate-unit": (["make", "-n", "format"], [
        ({"test/cli/unit_fmt.c": "/* Deliberately duplicates test/base/unit_fmt.c. */\n"},
         "Duplicate unit test basenames unit_fmt.c"),
        ({}, None),
    ]),
}
