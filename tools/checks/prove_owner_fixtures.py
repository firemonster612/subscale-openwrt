#!/usr/bin/env python3
"""Planted cases for the single-owner checks. A line ending in MARK must be named in the
check's message by its line number; the other plants need only be named by file."""
import sys

from prove_tree import MARK
from single_owner_rules import RULES, View, router_ceiling

ceiling = router_ceiling()

OWNERS = {
    "01-renameat": ("src/app", "int renameat(int, const char *, int, const char *);"),
    "02-seek": ("src/app", "#define COPY_SEEK_CUR 1"),
    "03-mkdir": ("src/app", "void bad(void) { mkdir(path, 0700); }"),
    "04-openssl-init": ("src/app", "void bad(void) { EVP_add_digest(md); }"),
    "05-tls-roots": ("src/app", 'const char *bad(void) { return getenv("SSL_CERT_FILE"); }'),
    "06-bypass-connect": ("src/app", "void bad(void) { sock_tcp_connect_bypass(addr, len); }"),
    "07-netmap-json": ("src/app", 'void bad(void) { json_value_member(netmap_string(m, n->capmap), '
                        'n->capmap.len, "cap", &len); }'),
    "08-json-null": ("src/app", 'void bad(void) { memcmp(s, "null", 4); }'),
    "09-routing-literals": ("src/os", "enum { BAD_TABLE = 52, BAD_SUBSYSTEM = 10u << 8 };"),
    "10-firewall-mark": ("src/app", 'const char mask[] = "0x40000/0xff0000";'),
    "11-upnp-state": ("src/app", "void bad(void) { p->upnp.device.n = 0; }"),
    "12-state-keys": ("src/app", 'const char key[] = "_current-profile";'),
    "13-localapi-prefix": ("src/app", 'const char prefix[] = "/localapi/v0/";'),
    "14-localapi-state": ("src/app", "void bad(void) { localapi_state_area(r); }"),
    "15-posix-spawn": ("src/app", "void bad(void) { posix_spawnp(pid, file, a, b, argv, env); }"),
    "16-x25519-clamp": ("src/app", "void bad(void) { key[0] &= 248; }"),
    "17-key-bucket": ("src/app", "unsigned bad(unsigned h) { return h * UINT32_C(2654435761); }"),
    "18-h2-fields": ("src/app", "int bad(struct h2_conn *c) { return c->failed; }"),
    "20-cap-version": ("src/app", "enum { BAD_CAP = 148 };"),
    "21-acme-directory": ("src/app", 'void bad(void) { getenv("TS_DEBUG_ACME_DIRECTORY_URL"); }'),
    "22-disco-prefix": ("src/app", "enum { BAD_PREFIX = offsetof(struct disco_msg, endpoints) };"),
    "23-disco-magic": ("src/app", "const char tag[] = {0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac};"),
    "25-localapi-headers": ("src/app", 'const char header[] = "Tailscale-Cap";'),
    "26-cli-clear-error": ("src/app", 'void bad(void) { cli_fail(""); }'),
    "27-peerapi-framing": ("src/peerapi/peerapi_http.c", '#include "dns/dns.h"'),
    "28-env-knobs": ("src/app", 'void bad(void) { getenv("TS_UNOWNED_CHECK"); }'),
    "31-test-clock": ("test/cli", "int epoll_wait(int fd, struct epoll_event *e, int n, int t) {}"),
    "32-test-scratch": ("test/cli", 'void bad(void) { getenv("TMPDIR"); mkstemp(file); }'),
    "33-test-includes": ("test/cli", '#include "../engine/engine_stub.h"'),
    "34-test-global-writes": ("test/cli", "void bad(void) { ipn_b.prefs.want_running = 1; }"),
    "36-check-import": ("harness/check", 'package check\nimport _ `subscale/harness/scenario`'),
    "37-process-env": ("harness/check", 'package check\nfunc bad() { os.Setenv("A", "B") }'),
    "38-go-sleep": ("harness/check", 'package check\nimport clock "time"\n'
                    'func bad() {\n_ = "waits on monotonic time"\nclock.Sleep(1)\n}'),
    "39-scenario-name": ("harness/scenario", 'package scenario\n'
                         'func bad(f *scenarioDef) bool { name := f.name; return `fresh` == name }'
                         f'{MARK}\n'
                         'func badSwitch(def *scenarioDef) { switch def.name { case "", "fresh": } }'
                         f'{MARK}\n'
                         'func init() { register(scenarioDef{name: "fresh", body: badBody}) }\n'
                         'func badBody(r scenarioRun) error {\n'
                         f'    if r.name == "fresh" {{ return nil }}{MARK}\n'
                         f'    switch r.name {{ case plantedScenarioName: }}{MARK}\n'
                         f'    if r.name < plantedScenarioName {{ return nil }}{MARK}\n'
                         '    return nil\n}'),
    "40-node-process": ("harness/scenario", "package scenario\nfunc bad(n *node) { n.launch() }"),
    "41-daemon-socket": ("harness/scenario", 'package scenario\n'
                         'func bad(dir string) { filepath.Join(dir,\n "tailscaled.sock",\n) }'),
    "42-router-ceiling": ("docs", f"The ceiling is {ceiling:,} bytes."),
    "43-wall-clock": ("src/app", "void bad(void) { clock_gettime(CLOCK_REALTIME, &now); }"),
    "44-monotonic-clock": ("src/app", "void bad(void) { clock_gettime(CLOCK_MONOTONIC, &now); }"),
    "45-function-size": ("src/app", "// NOLINT(readability-function-size) -- deliberately planted"),
    "46-ssh-action": ("src/ssh/ssh_auth.c",
                     'void bad(void) { json_value_member(action, n, "accept", &len); }'),
    "47-serve-identity-headers": ("src/serve", 'const char header[] = "Tailscale-User-Login";'),
    "48-serve-sides": ("src/serve", "void bad(void) {\n"
                       f"    r->side[0] = r->side[1];{MARK}\n"
                       f"    r->buffer[0].used = 0;{MARK}\n}}"),
    "49-netmap-offset": ("src/app", f'#include "netmap/netmap_internal.h"{MARK}\n'
                        f"void bad(void) {{ netmap_at_off(map, offset); }}{MARK}"),
    "50-test-private-header": ("test/cli", '#include "netmap/netmap_internal.h"'),
    "51-raw-key-parameter": ("src/proto/disco.h", "void disco_bad(const uint8_t untyped[32]);"),
    "52-child-wait": ("src/app", "void bad(void) {\n"
                      f"    waitpid(123, 0, 0);{MARK}\n"
                      f"    wait4(123, 0, 0, 0);{MARK}\n"
                      f"    syscall(SYS_pidfd_open, 123, 0);{MARK}\n}}"),
    "55-sigchld": ("test/app", "void bad(void) { raise(SIGCHLD); }"),
    "56-lifecycle-writes": ("src/acme",
                            "void bad(struct acme_order *o) { o->phase = ACME_PHASE_FAILED; }"),
    "60-derpconn-fields": ("src/magic", "int bad(const struct derpconn *c) { return c->feeding; }"),
    "59-proxy-sides": ("src/proxy", "void bad(void) { r->side[0] = r->side[1]; }"),
    "61-literal-length": ("src/acme", 'void bad(const char *s) {\n'
                          f'    cli_out("ok\\n", 3);{MARK}\n'
                          f'    strncmp(s, "tcp:", 4u);{MARK}\n'
                          f'    memcmp("tag:", value(s, 1), 4);{MARK}\n}}'),
    "62-stored-errno": ("src/conn", "void bad(struct conn *c) { c->err = (uint8_t)errno; }"),
    "63-wg-slots": ("src/wg", "void bad(void) { w->staged[slot - 1].next = 0; }"),
    "64-parser-results": ("src/serveconfig", "int bad(void) { return -2; }"),
    "65-oracle-wire-map": ("harness/oracle", 'package oracle\n'
                           f'func bad(f fields) string {{ return f.values[fieldHex] }}{MARK}\n'
                           f'func badWrite(v fieldValues) {{ v[fieldHex] = "00" }}{MARK}'),
    "66-tka-verified": ("src/tka", "struct tka_verified bad(const struct tka_aum *x) {\n"
                        f"    struct tka_verified v;\n    v.a = x;{MARK}\n"
                        f"    return (struct tka_verified){{x}};{MARK}\n}}"),
    "67-tka-store-index": ("src/ipn", "unsigned bad(void) { return ipn_tka.store.n; }"),
    "68-errno-text": ("src/app", "void bad(void) {\n"
                      f"    strerror(errno);{MARK}\n"
                      f"    strerror_r(errno, buf, sizeof buf);{MARK}\n"
                      f"    perror(\"connect\");{MARK}\n}}"),
    "69-prefs-raw": ("src/app", "int bad(const struct ipn_prefs *p) {\n"
                     "    return p->raw_advertise_tags[0] || p->persist.raw_groups[0];\n}"),
    "70-test-assert": ("test/base", "void bad(void) {\n"
                       f"    assert (1);{MARK}\n}}"),
    "71-test-stdio": ("test/os/bench_system.c", "void bad(void) {\n"
                      '    const char *text = "printf(";\n'
                      '    printf("%.2f", 1.0);\n'
                      f'    printf("%d", 1);{MARK}\n'
                      f'    snprintf(buf, sizeof buf, "%u", 1u);{MARK}\n'
                      f'    fprintf(stderr, "%u", 1u);{MARK}\n'
                      f'    dprintf(fd, "%u", 1u);{MARK}\n'
                      f'    fopen(path, "r");{MARK}\n'
                      f'    puts("text");{MARK}\n}}'),
    "72-test-entry-points": ("src/ipn", f'#include "control/control_testing.h"{MARK}\n'
                             "void bad(void) {\n"
                             f"    control_test_report();{MARK}\n}}"),
    "73-product-assert": ("src/base", f"#include <assert.h>{MARK}\n"
                          f"void bad(void) {{ assert(0); }}{MARK}"),
    "74-dns-cancel-all": ("src/base", f"void bad(void) {{\n    dns_doh_cancel(NULL);{MARK}\n"
                           f"    dns_fwd_cancel(NULL);{MARK}\n}}"),
    "75-crypto-equal": ("src/base", "void bad(void) { crypto_memeq(a, b, 32); }"),
    "76-timer-stop-clears-when": ("src/base", "void bad(struct loop_timer *t) {\n"
                                 f"    loop_timer_stop(t);{MARK}\n    t->when = 0;\n"
                                 f"    loop_timer_stop(&state.timer);{MARK}\n"
                                 "    state.timer.when = 0;\n}"),
    "77-os-change-parameter": ("src/os/os_change_internal.h", f"void bad(bool add);{MARK}\n"
                               f"void bad2(int fd, bool remove);{MARK}\nvoid bad3(int add);{MARK}"),
    "78-cli-localapi-wrap": ("test/cli", "int __wrap_lc_call(void);"),
    "79-scenario-omit-env": ("harness/scenario", 'package scenario\nimport env "os"\n'
                             'var ignored = env.Getenv("OMIT_SSH")'),
    "80-oracle-one-in": ("harness/oracle", 'package oracle\nimport "math/rand"\n'
                         'func bad(r *rand.Rand) bool { return r.Intn(4) == 0 }'),
    "81-check-command": ("harness/check", 'package check\nimport cmd "subscale/harness/command"\n'
                          'func init() { cmd.Register("bad", nil) }'),
    "82-firewall-chains": ("src/base", 'const char name[] = "ts-input";'),
    "83-tun-name": ("src/base", 'const char name[] = "tailscale0";'),
    "84-sock-rx": ("src/base", "void bad(void) { sock_rx[0] = 0; }"),
    "85-router-option-text": ("src/base", f'const char mode[] = "nodivert";{MARK}\n'
                              f'const char flag[] = "with --snat-subnet-routes=false";{MARK}'),
    "86-test-loop-watchdog": ("test/cli", "void bad(void) {\n"
                              f'    CHECK(!"conn stalled");{MARK}\n'
                              f"    loop_timer_set(&watchdog, 5000);{MARK}\n"
                              "    CHECK(!loop_run());\n    loop_timer_stop(&watchdog);\n}"),
    "87-test-listener": ("test/cli", f"void bad(int fd) {{\n    bind(fd, at, len);{MARK}\n"
                         "    listen(fd, 1);\n}"),
    "88-test-pass-line": ("test/cli", "void bad(void) {\n"
                          f'    fd_printf(1, "unit PASS\\n");{MARK}\n'
                          f'    fd_printf(1,{MARK}\n              "ok 3 tests\\n");\n}}'),
    "89-fixture-names": ("test/proto/h2_wire_fixture.h", f"static int planted;{MARK}\n"
                         "enum h2_wire_review_names_value {\n"
                         "    H2_WIRE_FIRST,\n"
                         f"    UNPREFIXED_SECOND,{MARK}\n"
                         "};"),
    "90-loop-fd-fields": ("src/base", "void bad(void) {\n"
                          f"    io = (struct loop_fd){{fd, EPOLLIN, ready}};{MARK}\n}}\n"
                          f"struct loop_fd planted = {{3, 0, 0}};{MARK}"),
}

GO_AST = {rule.name for rule in RULES if rule.view is View.AST}
if set(OWNERS) != {rule.name for rule in RULES}:
    sys.exit("Keep one planted violation in prove.py for each single-owner rule.")

STALE = (
    ("05-tls-roots", "src/proto/tls.c", {
        "src/app/check_owner_missing*.c": None,
        "src/app/check_owner_stale.c": '// getenv("SSL_CERT_FILE");\n',
    }),
    ("39-scenario-name", "harness/scenario/all_test.go", {
        "harness/scenario/check_owner_stale.go": 'package scenario\n'
                                                'func empty(d *scenarioDef) bool { return d.name == "" }\n',
    }),
)

IGNORED = {
    "src/app/check_owner_comments.c": '/* mkdir(path, 0700); "/localapi/v0/" */\n'
                                      'const char text[] = "renameat( in a string";\n'
                                      '// getenv("SSL_CERT_FILE");\n',
    "test/cli/check_owner_comments.c": "int valid(void) { if (clock_gettime(id, ts)) { return 1; }"
                                       " return 0; }\n"
                                       'const char test_text[] = "assert(0); printf(1); puts(2); snprintf(3); fopen(4)";\n'
                                       "// assert(0); printf(1); puts(2);\n"
                                       '// fd_printf(1, "PASS");\n'
                                       "struct loop_fd zero = {0};\n"
                                       "void named(void) { io = (struct loop_fd){.fd = 1}; }\n",
    "harness/check/check_owner_comments.go": 'package check\nimport "time"\n'
                                             '// import "subscale/harness/scenario"\n'
                                             'const example = `os.Setenv("X", "Y")`\n'
                                             'func paced() {\n // Pace against the monotonic clock.\n'
                                             'time.Sleep(1)\n}\n',
    "docs/check_owner_comments.md": f"<!-- {ceiling} -->\n",
}
