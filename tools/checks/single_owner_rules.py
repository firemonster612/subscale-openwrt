"""List ownership rules, their matchers, and the exceptions they allow."""
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
import re
from typing import Callable, Iterable

from c_source import ASSIGN, C_CONTINUED_TOKENS, QUOTED
from c_lifecycle import lifecycle_writes
from tables import read_table
from test_conventions import (TEST_FLOAT_PRINTF, fixture_names, foreign_test_entry, raw_listener,
                              test_stdio)


class View(str, Enum):
    CODE = "code"          # Strip comments and literals.
    RAW = "raw"
    CLEAN = "clean"        # Strip comments only.
    OUTSIDE_LITERALS = "outside-literals"  # Keep text for context, match outside literals.
    AST = "ast"


@dataclass(frozen=True)
class Rule:
    name: str
    pattern: str | Callable[[str, Path], Iterable[re.Match]]
    applies: tuple[str, ...]
    allowed: tuple[str, ...]
    remedy: str
    view: View = View.CODE

    def __post_init__(self):
        if not isinstance(self.view, View):
            raise ValueError(f"{self.name}: unknown rule view {self.view!r}; use View.")


def h2_fields(code, _path):
    names = set(re.findall(r"\bstruct\s+h2_conn\b\s*"
                           r"(?:(?:const|volatile)\s+)*\*?\s*"
                           r"(?:(?:const|volatile)\s+)*(\w+)", code))
    # The two aggregate owners call their embedded struct h2_conn "h2".
    receiver = r"(?:->|\.)\s*h2"
    if names:
        receiver += r"|\b(?:" + "|".join(sorted(names)) + ")"
    return re.finditer(rf"(?:{receiver})\s*(?:->|\.)\s*(?:failed|goaway|settings_seen)\b", code)


CALL_TOKENS = re.compile(QUOTED + r"|`[^`]*`|[();{}]", re.S)


def calls(source, function):
    for call in re.finditer(rf"\b{function}\s*\(", source):
        depth = 1
        for token in CALL_TOKENS.finditer(source, call.end()):
            if len(token[0]) != 1:
                continue
            if token[0] in ";{}":
                break
            depth += 1 if token[0] == "(" else -1
            if depth == 0:
                yield call, source[call.end():token.start()]
                break


def seek_constants(code, _path):
    yield from re.finditer(r"^[ \t]*#\s*define\s+(?:\w+_)?SEEK_(?:SET|CUR|END)\b"
                           r"|\b\w*SEEK_(?:SET|CUR|END)\s*=\s*[012]\b", code, re.M)
    for call, args in calls(code, "lseek"):
        if re.search(r",\s*[012][uUlL]*\s*$", args):
            yield call


def netmap_json(code, _path):
    for call, args in calls(code, "json_value_member"):
        if re.search(r"(?:->|\.)\s*(?:capmap|metadata)\b", args):
            yield call


def literal_length(source, _path):
    literal = r'(?:"(?:\\.|[^"\\])*"\s*)+'
    number = r"(?:0[xX][\da-fA-F]+|\d+)[uUlL]*"
    for call, args in calls(source, "cli_out"):
        if re.fullmatch(rf"\s*{literal},\s*{number}\s*", args):
            yield call
    for call, args in calls(source, r"(?:strncmp|memcmp)"):
        if re.fullmatch(rf"\s*(?:{literal},.+|.+,\s*{literal}),\s*{number}\s*", args, re.S):
            yield call


def daemon_socket(source, _path):
    yield from re.finditer(r'\+\s*"/?tailscaled\.sock"', source)
    for call, args in calls(source, r"(?:filepath|path)\s*\.\s*Join"):
        if re.search(r',\s*(?:"tailscaled\.sock"|`tailscaled\.sock`)\s*(?:,\s*)?$', args):
            yield call


def function_size_suppressions(text, _path):
    pattern = re.compile(r"\bNOLINT(?:NEXTLINE|BEGIN|END)?\([^)]*\breadability-function-size\b")
    for token in C_CONTINUED_TOKENS.finditer(text):
        if token[0].startswith(("//", "/*")):
            yield from pattern.finditer(text, token.start(), token.end())


def foreign_internal(source, path):
    for match in re.finditer(r'^[ \t]*#\s*include\s*["<](?:\.\./)*'
                             r'(?P<module>\w+)/[^">\n]*_internal\.h[">]', source, re.M):
        if match["module"] != path.parts[1]:
            yield match


def raw_key_parameters(code, _path):
    yield from re.finditer(r"(?<=[(,])\s*(?:(?:const|volatile)\s+)*uint8_t\s+"
                           r"(?P<param>\w+)\s*\[\s*32\s*\]", code)


def derpconn_fields(code, _path):
    """Members named through anything declared a struct derpconn: a variable, an array, a
    struct member or a function returning one."""
    names = set(re.findall(r"\bstruct\s+derpconn\b\s*(?:(?:const|volatile)\s+)*\*?\s*"
                           r"(?:(?:const|volatile)\s+)*(\w+)", code))
    if names:
        yield from re.finditer(rf"\b(?:{'|'.join(sorted(names))})\s*"
                               r"(?:\([^()]*\)|\[[^\]]*\])?\s*(?:->|\.)\s*\w+", code)


def tka_verified_made(code, _path):
    yield from re.finditer(r"\(\s*struct\s+tka_verified\s*\)\s*\{"
                           r"|\bstruct\s+tka_verified\s+\w+\s*=\s*\{", code)
    names = set(re.findall(r"\bstruct\s+tka_verified\s*\*?\s*(\w+)", code))
    if names:
        yield from re.finditer(rf"\b(?:{'|'.join(sorted(names))})\s*(?:->|\.)\s*a\b{ASSIGN}", code)


def router_ceiling():
    budget = Path(__file__).with_name("budget.py").read_text()
    return int(re.search(r"^ROUTER_CEILING\s*=\s*([\d_]+)", budget, re.M)[1])


def ceiling_pattern(ceiling):
    alternatives = (str(ceiling), f"{ceiling:,}", f"{ceiling:_}")
    return r"(?<!\w)(?:" + "|".join(map(re.escape, alternatives)) + r")(?!\w)"


PRODUCT = ("src/*.c", "src/*.h")
TEST = ("test/*.c", "test/*.h")
HARNESS = ("harness/*.go",)
PUBLIC_HEADERS = read_table("tools/checks/public-headers.txt", strict=True)
# Headers whose 32-byte values all have a type in base/key.h. proto's other headers carry
# Noise, SSH and handshake bytes for the crypto layer and stay raw; ts2021.h and ctrlconn.h
# take the machine keys of the control handshake.
KEY_HEADERS = (*(f"src/{module}/{header}"
                 for module in ("wg", "magic", "derp", "relay", "engine", "control", "netmap",
                                "ipn")
                 for header in PUBLIC_HEADERS[module]),
               "src/proto/derp.h", "src/proto/disco.h", "src/proto/ts2021.h",
               "src/proto/ctrlconn.h", "src/ipn/ipn_internal.h",
               "src/cli/cli_lock.h")


# Missing IDs are retired. Keep old IDs stable for diagnostics and proof names.
RETIRED_IDS = {19, 24, 29, 30, 35, 53, 54, 57, 58}
RULES = (
    Rule("01-renameat", r"\brenameat\s*\(", PRODUCT,
         ("src/base/fs.h", "src/base/atomic_file.c",
          "src/taildrop/taildrop_store.c"),  # Publishes a resumable upload after conflict checks.
         "Include base/fs.h for renameat and use base/atomic_file.h for transactional writes."),
    Rule("02-seek", seek_constants, PRODUCT, ("src/base/fs.h",),
         "Use the seek constants in base/fs.h."),
    Rule("03-mkdir", r"\bmkdir\s*\(", PRODUCT,
         ("src/base/fs.c",
          "src/app/daemon.c",  # The daemon makes only the immediate socket directory.
          "src/dns/dns_os_resolvconf.c"),  # resolvconf tries distinct single directories.
         "Use fs_mkdir_all from base/fs.h to create parent directories."),
    Rule("04-openssl-init", r"\b(?:OPENSSL_init_ssl|EVP_add_digest)\s*\(", PRODUCT,
         ("src/proto/tls.c",
          "src/acme/acme_crypto.c"),  # Standalone JWS signing and key decoding use libcrypto.
         "Use tls_context_new from proto/tls.h to initialize TLS."),
    Rule("05-tls-roots", r'\bgetenv\s*\(\s*"SSL_CERT_FILE"\s*\)', PRODUCT,
         ("src/proto/tls.c",), "Use tls_https_options from proto/tls.h.", View.OUTSIDE_LITERALS),
    Rule("06-bypass-connect", r"\bsock_tcp_connect_bypass\b", PRODUCT,
         ("src/base/sock.c", "src/base/sock.h", "src/httpc/*", "src/control/control_conn.c",
          "src/derp/derp_dial.c",
          "src/conn/conn.c",  # DIAL_SYSTEM is the shared non-HTTP system dialer.
          "src/portmap/portmap_upnp.c"),  # UPnP speaks HTTP to a LAN gateway with its own state machine.
         "Use httpc/httpc.h or conn/conn.h, or the control or DERP connection functions."),
    Rule("07-netmap-json", netmap_json, PRODUCT,
         ("src/netmap/*",),
         "Use netmap_node_has_cap (netmap/netmap.h) or netmap_metadata (netmap/netmap_metadata.h)."),
    Rule("08-json-null", r'"null"\s*,\s*4\b', PRODUCT,
         ("src/proto/json_write.c",
          "src/ipn/ipn_tka_sign.c",  # Delivers a complete serialized response.
          "src/serveconfig/serve_config.c"),  # Returns a borrowed serialized view of an empty config.
         "Use json_value_is_null to read null or json_null to write it (proto/json.h).", View.OUTSIDE_LITERALS),
    Rule("09-routing-literals", r"\b10[uUlL]*\s*<<\s*8[uUlL]*\b|\b52[uUlL]*\b",
         ("src/os/*.c", "src/os/*.h"), ("src/os/router.h",),
         "Use ROUTER_TABLE in os/router.h or NFT_TYPE in os/netfilter_nft_internal.h."),
    Rule("10-firewall-mark", r"\b0[xX](?:[fF]{2}0000|40000)[uUlL]*\b", PRODUCT,
         ("src/os/netfilter_internal.h", "src/base/sock.h"),
         "Use SOCK_BYPASS_MASK from base/sock.h or the NETFILTER_* constants in os/netfilter_internal.h.",
         View.CLEAN),
    Rule("11-upnp-state", r"->\s*upnp\s*\.", PRODUCT,
         ("src/portmap/portmap_upnp.c", "src/portmap/portmap_ssdp.c", "src/portmap/portmap_trace.c",
          "src/portmap/portmap.c"),  # Resets discovered devices on policy and interface changes.
         "Use the portmap_upnp functions in portmap/portmap_internal.h or portmap/portmap.h."),
    # Exclude the reference CLI flag --profile-seconds.
    Rule("12-state-keys", r'"(?:_profiles|_current-profile|_machinekey)"|"profile-(?!seconds")[^"\n]*"', PRODUCT,
         ("src/ipn/ipn_internal.h",), "Use the named IPN state keys in ipn/ipn_internal.h.",
         View.OUTSIDE_LITERALS),
    Rule("13-localapi-prefix", r'"/localapi/v0/"', PRODUCT,
         ("src/localapi/localapi.c",
          "src/cli/cli_debug_localapi.c"),  # Expands bare debug arguments before displaying the URL.
         "Use the route table in localapi/localapi.c or the request builder in cli/cli_http.h.",
         View.OUTSIDE_LITERALS),
    Rule("14-localapi-state", r"\blocalapi_state_area\s*\(", PRODUCT,
         ("src/localapi/localapi_internal.h", "src/localapi/localapi.c"),
         "Use LOCALAPI_STATE in localapi/localapi_internal.h."),
    Rule("15-posix-spawn", r"\bposix_spawnp?\s*\(", PRODUCT,
         ("src/base/proc.c", "src/os/netfilter_exec.c"),  # Netfilter needs its own process group.
         "Use proc_spawn for a child or netfilter_exec for an iptables command."),
    Rule("16-x25519-clamp", r"&=\s*(?:248|0[xX][fF]8)[uUlL]*\b", PRODUCT,
         ("src/crypto/*",), "Use crypto_x25519_generate in crypto/crypto.h."),
    Rule("17-key-bucket", r"\b2654435761[uUlL]*\b", PRODUCT,
         ("src/base/key_bucket.h",), "Use key_bucket from base/key_bucket.h."),
    Rule("18-h2-fields", h2_fields, PRODUCT, ("src/proto/*",),
         "Use h2_accepts_streams, h2_goaway_received or h2_settings_seen in proto/h2.h."),
    Rule("20-cap-version", r"\b148[uUlL]*\b", PRODUCT,
         ("src/tailcfg/tailcfg.h",
          "src/wg/wg.h",  # WireGuard initiation packet size.
          "src/proto/hpack_table.h"),  # Generated Huffman table.
         "Use TS_CAP_VERSION_NUM from tailcfg/tailcfg.h."),
    Rule("21-acme-directory", r'\bgetenv\s*\(\s*"TS_DEBUG_ACME_DIRECTORY_URL"\s*\)', PRODUCT,
         ("src/acme/acme_order.c",), "Use acme_directory from acme/acme_order.h.", View.OUTSIDE_LITERALS),
    Rule("22-disco-prefix", r"\boffsetof\s*\(\s*struct\s+disco_msg\b", PRODUCT,
         ("src/proto/disco.c",
          "src/magic/magic_relay.c"),  # Copies the active message prefix before opening its shared buffer.
         "Use disco_msg_reset and the encoders in proto/disco.h."),
    Rule("23-disco-magic", r"\b0[xX]54\s*,\s*0[xX]53\s*,\s*0[xX][fF]0\s*,\s*0[xX]9[fF]"
         r'\s*,\s*0[xX]92\s*,\s*0[xX][aA][cC]|"TS(?:💬|\\x[fF]0\\x9[fF]\\x92\\x[aA][cC])"',
         PRODUCT, ("src/proto/disco.c",),
         "Use the disco framing functions in proto/disco.h.", View.OUTSIDE_LITERALS),
    Rule("25-localapi-headers", r'"(?:local-tailscaled\.sock|Tailscale-Cap)"', PRODUCT,
         ("src/cli/cli_http.c", "src/localapi/localapi.c", "src/localapi/localapi_reply.c"),
         "Use the request builder in cli/cli_http.h or the server helpers in localapi/localapi_internal.h.",
         View.OUTSIDE_LITERALS),
    Rule("26-cli-clear-error", r'\bcli_fail\s*\(\s*""\s*\)', PRODUCT, (),
         "Use cli_clear_error from cli/cli.h.", View.OUTSIDE_LITERALS),
    Rule("27-peerapi-framing", r'^[ \t]*#\s*include\s*["<](?:dns|taildrop)/',
         ("src/peerapi/peerapi_http.c",), (),
         "Use the framing limits and handler interfaces in peerapi/peerapi_internal.h.", View.OUTSIDE_LITERALS),
    Rule("28-env-knobs", r'\bgetenv\s*\(\s*"TS_[^"\n]*"\s*\)', PRODUCT,
         ("src/acme/acme_order.c",  # Reads the directory URL when selecting the ACME service.
          "src/cli/cli_netcheck_bind.c",  # Reads a debug bind address for the CLI probe.
          "src/cli/cli_ssh.c",  # Invalid debug values must not abort ssh execution.
          "src/localapi/localapi_cert.c",  # Reads a UID or account name for certificate access.
          "src/logtail/logtail.c",  # Reads a startup log-server URL after policy.
          "src/logtail/logtail_id.c",  # Reads the startup log directory override.
          "src/os/netfilter_detect.c"),  # Reads a startup firewall implementation name.
         "Read boolean TS_ knobs with flag_env_bool or flag_env_bool_default_true from base/flag.h.",
         View.OUTSIDE_LITERALS),
    Rule("31-test-clock", r'\b(?:__wrap_clock_gettime|(?:u?sleep)\s*\()'
         r'|\bint\s+(?:clock_gettime|epoll_wait)\s*\([^;{}]*\)\s*\{'
         r'|^[ \t]*#\s*include\s*["<]lwip/priv/', TEST,
         ("test/support/clock.h",
          "test/cli/unit_cli_lock.c",  # Delays the FIFO's second write to exercise repeated key-file reads.
          "test/conn/unit_conn_lwip.c",  # Drives lwIP's periodic TCP timer directly.
          "test/netstack/unit_netstack_tcp.c",  # Inspects TCP pcb state across timer transitions.
          "test/portmap/portmapcheck.c"),  # Reads a clock controlled by the portmap transcript.
         "Use test/support/clock.h and loop_drive from test/support/loop_drive.h.", View.OUTSIDE_LITERALS),
    Rule("32-test-scratch", r'\b(?:getenv\s*\(\s*"TMPDIR"\s*\)|mk[ds]temp\s*\()',
         TEST, ("test/support/scratch.h",),
         "Use scratch_dir or scratch_file from test/support/scratch.h.", View.OUTSIDE_LITERALS),
    Rule("33-test-includes", r'^[ \t]*#\s*include\s*["<]\.\./'
         r'(?!support/|\w+/\w+_fixture\.h[">])[^/\s]+/', TEST, (),
         "Include another module's fixture as ../<dir>/<name>_fixture.h; put only module-free "
         "helpers in test/support/.", View.OUTSIDE_LITERALS),
    Rule("34-test-global-writes", r"\bipn_b\s*(?:\.\s*\w+\s*)+" + ASSIGN, TEST, (),
         "Use test/ipn/ipn_profile_fixture.h."),
    Rule("36-check-import", "scenario import", ("harness/check/*.go",), (),
         "Use subscale/harness/diff or subscale/harness/sys from harness/check.", View.AST),
    Rule("37-process-env", r"\bos\s*\.\s*Setenv\s*\(",
         ("harness/check/*.go", "harness/sys/*.go"), (),
         "Set exec.Cmd.Env for the command instead of setting process-wide environment."),
    Rule("38-go-sleep", "undocumented sleep", HARNESS, (),
         "Use sys.WaitFor or say which clock the sleep waits on.", View.AST),
    Rule("39-scenario-name", "scenario name comparison", ("harness/scenario/*.go",),
         ("harness/scenario/all_test.go",),  # Fake workers dispatch by the names of test fixtures.
         "Use a field of scenarioDef in harness/scenario/registry.go.", View.AST),
    Rule("40-node-process", r"(?:\.\s*cmd\s*\.\s*Process\s*\.\s*Kill\s*\(\s*\)"
         r"|\.\s*launch\s*\()", ("harness/scenario/*.go",),
         ("harness/scenario/node.go",  # Owns daemon launch and termination.
          "harness/scenario/scenario.go",  # Prepares all nodes before the readiness pass.
          "harness/scenario/scenario_omit_netstack.go",  # Waits for userspace startup to be rejected.
          "harness/scenario/scenario_omit_router.go",  # Records the rejected TUN startup's exit code.
          "harness/scenario/router_fixture.go"),  # Returns the configured node before readiness.
         "Use node.start, node.restart or node.kill in harness/scenario/node.go."),
    Rule("41-daemon-socket", daemon_socket, HARNESS, ("harness/sys/daemon.go",),
         "Use sys.DaemonSocket in harness/sys/daemon.go, or node.socket() in a scenario.", View.OUTSIDE_LITERALS),
    Rule("42-router-ceiling", ceiling_pattern(router_ceiling()), ("*.md",), ("tools/checks/budget.py",),
         "Name ROUTER_CEILING in tools/checks/budget.py or refer to make size.", View.CLEAN),
    Rule("43-wall-clock", r"\bclock_gettime\s*\(\s*CLOCK_REALTIME\b", PRODUCT,
         ("src/base/loop.c",), "Use loop_wall_clock from base/loop.h."),
    Rule("44-monotonic-clock", r"\bclock_gettime\s*\(\s*CLOCK_MONOTONIC\b", PRODUCT,
         ("src/base/loop.c",), "Use loop_now, loop_now_us or loop_now_ns from base/loop.h."),
    Rule("45-function-size", function_size_suppressions, PRODUCT, (),
         "Split the function by responsibility to meet the clang-tidy size and nesting limits.", View.RAW),
    Rule("46-ssh-action", r"\bjson_value_member\s*\(",
         ("src/ssh/ssh_auth.c", "src/ssh/ssh_access.c"), (),
         "Use the parsed SSH grant and its action from ssh/ssh_policy.h."),
    Rule("47-serve-identity-headers", r'"Tailscale-', ("src/serve/*.c", "src/serve/*.h"),
         ("src/serve/serve_proxy_headers.c",),
         "Use the identity header table in serve/serve_proxy_headers.c.", View.OUTSIDE_LITERALS),
    Rule("48-serve-sides", r"\b(?:side|buffer)\s*\[\s*[01][uUlL]*\s*\]", ("src/serve/*.[ch]",), (),
         "Index the relay with SERVE_CLIENT or SERVE_BACKEND from serve/serve_internal.h."),
    Rule("49-netmap-offset", r'\bnetmap_at_off\s*\(|^[ \t]*#\s*include\s*["<]'
         r'(?:[^">\n]*/)?netmap_internal\.h[">]', (*PRODUCT, *TEST),
         ("src/netmap/*", "test/netmap/*"),
         "Use typed references and the public accessors in netmap/netmap.h.", View.OUTSIDE_LITERALS),
    Rule("50-test-private-header", foreign_internal, TEST, (),
         "Use the owning module's public header or move the test into that module.", View.OUTSIDE_LITERALS),
    Rule("51-raw-key-parameter", raw_key_parameters, KEY_HEADERS, (),
         "Use the key types in src/base/key.h."),
    Rule("52-child-wait", r"\b(?:waitpid|wait4|(?:SYS_|__NR_)?pidfd_open)\b", PRODUCT,
         ("src/base/loop_child.c",), "Use loop_child_watch or loop_child_wait in base/loop_child.h."),
    Rule("55-sigchld", r"\bSIGCHLD\b", PRODUCT + TEST,
         ("src/ssh/ssh_child.c",),  # Resets the disposition in the session child before exec.
         "Watch children with loop_child_watch in base/loop_child.h."),
    Rule("56-lifecycle-writes", lifecycle_writes, PRODUCT, (),
         "Change the state through the struct's transition function. See src/base/lifecycle.h."),
    Rule("59-proxy-sides", r"\b(?:side|buffer)\s*\[\s*[01][uUlL]*\s*\]", ("src/proxy/*.[ch]",), (),
         "Index the relay with PROXY_CLIENT or PROXY_TARGET from proxy/proxy_internal.h."),
    Rule("60-derpconn-fields", derpconn_fields, PRODUCT + TEST,
         ("src/derp/*",
          "test/derp/derpcheck.c"),  # Measures the TX buffer and parser under backpressure.
         "Ask the connection through the functions in derp/derpconn.h; add one there when a "
         "caller needs more."),
    Rule("61-literal-length", literal_length, PRODUCT, (),
         "Use LIT or IS_LIT from base/lit.h to derive the length from the literal.", View.OUTSIDE_LITERALS),
    Rule("62-stored-errno", r"\(\s*uint8_t\s*\)\s*errno\b", PRODUCT, (),
         "Store errno with errno_byte from base/go_errno.h."),
    Rule("63-wg-slots", r"\b(?:keys|staged)\s*\[[^\];]*-\s*1[uUlL]*\s*\]", ("src/wg/*.[ch]",), (),
         "Use wg_slot_key or wg_slot_index from wg/wg_internal.h."),
    # Serve config, prefs, IPN and TKA name their second failure result.
    Rule("64-parser-results", r"\breturn\s*-\s*2\s*;",
         ("src/serveconfig/*.[ch]", "src/prefs/*.[ch]", "src/ipn/*.[ch]", "src/tka/*.[ch]"), (),
         "Return a named constant: add it to the function's result enum, as SERVE_PARSE_OVER_LIMIT "
         "or PICK_LOAD_FAILED do."),
    Rule("65-oracle-wire-map", "oracle wire map index", ("harness/oracle/*.go",),
         ("harness/oracle/fields.go",  # Implements the checked accessors.
          "harness/oracle/fuzz.go"),  # Adds the op envelope field before sending to the probe.
         "Use fields.get, fields.lookup or fields.set in harness/oracle/fields.go.", View.AST),
    # Each allowed file defines one way an AUM earns trust: verification (and the test seam),
    # reading it back from the store, and the builder's own signature.
    Rule("66-tka-verified", tka_verified_made, (*PRODUCT, *TEST),
         ("src/tka/tka_state.c", "src/tka/tka_chain.c", "src/tka/tka_build.c"),
         "Get a struct tka_verified from tka_aum_verify, the store or the builder; see tka/tka.h."),
    Rule("67-tka-store-index", r"\bstore\s*(?:\.|->)\s*(?:e|n)\b", PRODUCT, (),
         "Use tka_store_count, tka_store_find or tka_store_get from tka/tka_store.h."),
    Rule("68-errno-text", r"\b(?:strerror(?:_r)?|perror)\s*\(", PRODUCT, (),
         "Use go_errno_text from base/go_errno.h: the reference prints Go's wording.", View.CODE),
    # struct ipn_prefs keeps these prefs as JSON text; only the prefs module reads it.
    Rule("69-prefs-raw", r"\braw_(?:advertise_(?:tags|services)|drive_shares"
         r"|relay_server_static_endpoints|groups|attestation_key|disallowed_tka_state_ids)\b",
         PRODUCT, ("src/prefs/*",),
         "Use the list functions in prefs/ipn_prefs.h (ipn_prefs_next_route, "
         "ipn_prefs_next_string, ipn_prefs_count, ipn_prefs_list_start); add one there when a "
         "caller needs more."),
    Rule("70-test-assert", r"\bassert\s*\(", TEST, (),
         "Use CHECK from test/support/check.h."),
    Rule("71-test-stdio", test_stdio, TEST, (),
         "Use fmt or fd_printf from base/fmt.h, or open/read/write/close for files.",
         View.OUTSIDE_LITERALS),
    Rule("72-test-entry-points", foreign_test_entry, PRODUCT, (),
         "Test entry points are for test/ only; product code calls the module's public header.",
         View.OUTSIDE_LITERALS),
    Rule("73-product-assert", r"^\s*#\s*include\s*[<\x22]assert\.h[>\x22]|\bassert\s*\(",
         PRODUCT, (), "Return an error for invalid input or use STATIC_CHECK from base/static_check.h "
         "for compile-time invariants.", View.OUTSIDE_LITERALS),
    Rule("74-dns-cancel-all", r"\bdns_(?:doh|fwd)_cancel\s*\(\s*NULL\s*\)", PRODUCT, (),
         "Call dns_doh_close_all from dns/dns_doh.h or dns_fwd_cancel_all from dns/dns_fwd.h."),
    Rule("75-crypto-equal", r"\bcrypto_memeq\b", PRODUCT + TEST + HARNESS, (),
         "Use crypto_equal from crypto/crypto.h."),
    Rule("76-timer-stop-clears-when",
         r"\bloop_timer_stop\s*\(\s*(?P<address>&\s*)?(?P<timer>\w+(?:(?:\.|->)\w+)*)\s*\)\s*;"
         r"\s*(?P=timer)\s*(?(address)\.|->)\s*when\s*=\s*0[uUlL]*\s*;",
         PRODUCT, (), "Call loop_timer_stop from base/loop.h alone. It clears the timer's deadline."),
    Rule("77-os-change-parameter", r"(?<=[(,])\s*(?:bool\s+(?:add|remove)|int\s+add)\b",
         ("src/os/*.h",), (), "Pass OS_ADD or OS_DELETE using enum os_change from os/os_change_internal.h."),
    Rule("78-cli-localapi-wrap", r"\b__wrap_lc_\w+\b", ("test/cli/*.[ch]",), (),
         "Drive the CLI with LocalAPI request fixtures in test/cli/cli_request_fixture.h."),
    Rule("79-scenario-omit-env", "scenario omission env", ("harness/scenario/*.go",), (),
         "Read build omissions through sys.DaemonOmits in harness/sys/features.go.", View.AST),
    Rule("80-oracle-one-in", "oracle one-in draw", ("harness/oracle/*.go",),
         ("harness/oracle/fields.go",),
         "Use oneIn in harness/oracle/fields.go for a one-in-N draw.", View.AST),
    Rule("81-check-command", "check command registration", ("harness/check/*.go",),
         ("harness/check/modes.go", "harness/check/tls_memory.go"),
         "Register check commands in harness/check/modes.go.", View.AST),
    Rule("82-firewall-chains", r'"ts-(?:input|forward|postrouting)"', PRODUCT,
         ("src/os/netfilter.c",), "Use netfilter_chains and its IDs from os/netfilter_internal.h.",
         View.OUTSIDE_LITERALS),
    Rule("83-tun-name", r'"tailscale0"', PRODUCT, ("src/os/tun.h", "src/app/daemon.c"),
         "Use TUN_DEFAULT_NAME from os/tun.h for the default device name.",
         View.OUTSIDE_LITERALS),
    Rule("84-sock-rx", r"\bsock_rx\b", PRODUCT, ("src/base/sock.c",),
         "Borrow the receive buffer through sock_rx_borrow in base/sock.h."),
    Rule("85-router-option-text", r'"nodivert"|--snat-subnet-routes=false\b', PRODUCT,
         ("src/prefs/netfilter_mode.c", "src/cli/cli_exit.c"),
         "Use netfilter_mode_name from prefs/netfilter_mode.h or keep the exit-node warning "
         "in cli/cli_exit.c.", View.CLEAN),
    Rule("86-test-loop-watchdog",
         r'\bCHECK\s*\(\s*!\s*"[^"]*stall'
         r"|\bloop_timer_set\s*\(\s*(?P<timer>[^,;]+),[^;]*;\s*(?:CHECK\s*\(\s*!?\s*)?loop_run\s*\("
         r"[^;]*;\s*loop_timer_stop\s*\(\s*(?P=timer)\s*\)", TEST, (),
         "Bound the loop with loop_drive_run(limit_ms) or loop_drive_until from "
         "test/support/loop_drive.h.", View.CLEAN),
    Rule("87-test-listener", raw_listener, TEST,
         ("test/support/listener.h", "test/support/fake_localapi.h"),
         "Open a test server with listener_open, or listener_bind then listen, from "
         "test/support/listener.h; a DNS upstream uses test/support/port_pair.h."),
    Rule("88-test-pass-line", r'\bfd_printf\s*\(\s*1\s*,\s*(?:"(?:\\.|[^"\\])*"\s*)*'
         r'"(?:ok |(?:\\.|[^"\\])*\bPASS\b)', TEST, (),
         "Print nothing on success: the runner reports PASS for each unit. A unit prints only "
         "SKIP lines and size <name>: <n> bytes lines.", View.CLEAN),
    Rule("89-fixture-names", fixture_names, ("test/*_fixture.h",), (),
         "Start each file-scope name in a fixture header with the header's stem, as "
         "test/os/netmon_fixture.h names netmon_fixture_*."),
    Rule("90-loop-fd-fields", r"\(\s*struct\s+loop_fd\s*\)\s*\{(?!\s*[.}])"
         r"|\bstruct\s+loop_fd\s+\w+\s*=\s*\{(?!\s*(?:[.{}]|0\s*\}))", PRODUCT + TEST, (),
         "Name struct loop_fd's fields: (struct loop_fd){.fd = fd, .events = EPOLLIN, "
         ".cb = ready}."),
)


ids = [int(rule.name.split("-", 1)[0]) for rule in RULES]
assert ids == sorted(set(range(1, ids[-1] + 1)) - RETIRED_IDS), "Keep ownership rule IDs in order."
