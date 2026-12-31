#!/usr/bin/env python3
"""Enforce function ownership and reject exports unused outside their object."""
from collections import defaultdict
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).parent))
from allowlist import check_allowlists

# Shared helpers predate the directory layout; keep their public vocabulary.
shared = {
    "base/fmt": ["vfmt", "write_all", "fd_printf"],
    "base/netaddr": ["prefix"],
    "base/sock": ["netaddr"],
    # Split files that implement part of their family's public interface.
    "derp/derpconn_tx": ["derpconn"],
    "proto/json_write": ["json"],
    "proto/json_window": ["json"],
    "cli/cli_http": ["lc"],
    "prefs/ipn_prefs_parse": ["ipn_prefs"],
    "prefs/ipn_prefs_list": ["ipn_prefs"],
    "prefs/ipn_prefs_merge": ["ipn_prefs"],
    # lwIP's required clock callback is named by the upstream port interface.
    "netstack/lwip_port": ["sys"],
}

# Tests use these interfaces to drive or inspect the real product implementation.
test_seams = {
    ("src/acme/acme.c", "acme_job_size"): "asserts the active ACME job's memory bound",
    ("src/acme/acme_crypto.c", "acme_jwk"): "compares the JWS key encoding with Go",
    ("src/acme/acme_http.c", "acme_http_size"): "asserts ACME HTTP storage bounds",
    ("src/base/resolve.c", "resolve_set_paths"): "injects resolver configuration and hosts files",
    ("src/cli/cli_prefs_edit.c", "cli_prefs_edit_body"): "compares the edit request payload",
    ("src/cli/cli_up_start.c", "cli_up_request"): "compares the up request payload",
    ("src/control/control.c", "control_test_report"): "reads the status between two callbacks",
    ("src/control/control.c", "control_test_watchdog"): "reads the session deadline on a real clock",
    ("src/control/control_conn.c", "control_test_adopt_socket"): "hands the connection a socket with Noise up",
    ("src/control/control_response.c", "control_end"): "injects HTTP/2 stream completion",
    ("src/control/control_response.c", "control_headers"): "injects HTTP/2 response headers",
    ("src/control/control_retry.c", "control_test_next_step"): "reads when the backoff lets the session step again",
    ("src/dns/dns_os.c", "dns_os_set"): "drives OS resolver changes in a chroot",
    ("src/doctor/doctor_permissions.c", "doctor_format_groups"): "checks diagnosis for synthetic groups",
    ("src/engine/engine_datapath.c", "engine_test_deliver"): "delivers a packet as WireGuard decrypted it",
    ("src/engine/engine_datapath.c", "engine_test_has_peer"): "observes the WireGuard peer set",
    ("src/engine/engine_datapath.c", "engine_test_priority"): "observes the first message of a session",
    ("src/engine/engine_datapath.c", "engine_test_staged"): "observes packets awaiting a handshake",
    ("src/engine/engine_tsmp.c", "engine_tsmp_disco_key"): "builds discovery packets for the engine test",
    ("src/logtail/logtail_upload.c", "logtail_upload_head"): "captures the upload request headers",
    ("src/magic/magic_endpoint.c", "magic_path_indexes_valid"): "checks every path index bucket after churn",
    ("src/metrics/metrics.c", "metrics_test_reset"): "starts each case from a fresh process's counters",
    ("src/portmap/portmap_client.c", "portmap_probe_result"): "observes the current gateway probe",
    ("src/proto/disco.c", "disco_marshal"): "compares discovery encoding with Go",
    ("src/proto/disco.c", "disco_parse"): "compares discovery decoding with Go",
    ("src/proto/tls.c", "tls_close"): "drives close_notify in the TLS integration check",
    ("src/serve/serve_file_directory.c", "serve_file_entry_is_dir"): "forces the DT_UNKNOWN fallback",
    ("src/serve/serve_http_route.c", "serve_http_handler"): "observes handler selection",
    ("src/ssh/ssh_conn.c", "ssh_conn_reset"): "initializes connection fixtures for SSH protocol tests",
    ("src/ssh/ssh_conn.c", "ssh_test_take_sent"): "takes what a connection sends, as its socket",
    ("src/ssh/ssh_transport.c", "ssh_test_keyed"): "keys a connection as its first exchange does",
    ("src/tka/tka_state.c", "tka_test_verified"): "applies unsigned AUMs to test state bounds",
}


def product_symbols(manifest):
    objects = manifest.read_text().splitlines()
    if not objects:
        sys.exit(f"{manifest}: build non-LTO product objects with make symbols.")
    result = subprocess.run(["nm", "-A", "--format=posix", *objects], check=True,
                            capture_output=True, text=True)
    references = defaultdict(set)
    definitions = set()
    for line in result.stdout.splitlines():
        obj, _, entry = line.partition(": ")
        fields = entry.split()
        if len(fields) < 2:
            continue
        source = Path(obj).relative_to(manifest.parent).with_suffix(".c")
        if source.parts[0] not in ("src", "third_party"):
            continue
        name, kind = fields[:2]
        if kind in ("U", "w"):
            references[name].add(source.as_posix())
        # Vendor definitions are excluded, but references to our port callbacks count.
        if kind in ("T", "W") and source.parts[0] == "src":
            definitions.add((source.as_posix(), name))
    live = {(source, name) for source, name in definitions
            if name == "main" or references[name] - {source}}
    return definitions, live


def matches(name, prefix):
    return name == prefix or name.startswith(prefix + "_")


args = [arg for arg in sys.argv[1:] if arg != "--record"]
if not args or any(not Path(arg).is_file() for arg in args):
    sys.exit("Build non-LTO product objects with make symbols before checking symbols.")
definitions, live = set(), set()
for arg in args:
    profile_defs, profile_live = product_symbols(Path(arg))
    definitions.update(profile_defs)
    live.update(profile_live)
actual = {}
used_shared = set()
for source, name in sorted(definitions):
    module, stem = Path(source).parts[1], Path(source).stem
    if not any(matches(name, prefix) for prefix in (module, stem)):
        file = f"{module}/{stem}"
        prefixes = {(file, prefix) for prefix in shared.get(file, []) if matches(name, prefix)}
        used_shared.update(prefixes)
        if not prefixes:
            actual[f"naming: {source} {name}"] = [1, "Use the file stem or module prefix."]
    if (source, name) not in live and (source, name) not in test_seams:
        actual[f"dead-export: {source} {name}"] = [1, "Make this function static or delete it. Keep a test seam only if it exercises product behavior; explain it in symbols.py."]
stale_shared = {(file, prefix) for file, prefixes in shared.items() for prefix in prefixes} - used_shared
stale_seams = test_seams.keys() - (definitions - live)
stale = [f"shared {file} {prefix}" for file, prefix in sorted(stale_shared)]
stale.extend(f"test seam {source} {name}" for source, name in sorted(stale_seams))
if stale:
    sys.exit("\n".join(f"Remove stale symbol entry from symbols.py: {entry}" for entry in stale))
status = subprocess.run(["python3", "-I", "tools/checks/baseline.py",
                        "tools/checks/symbols.json", *[arg for arg in sys.argv[1:] if arg == "--record"]],
                       input=json.dumps(actual), text=True).returncode
allowlists = check_allowlists("symbols", {
    "shared-prefixes": sum(len(prefixes) for prefixes in shared.values()),
    "test-seams": len(test_seams),
})
sys.exit(status or allowlists)
