#!/usr/bin/env python3
"""Check the product's interpreter/dependencies and load firmware libraries in qemu."""
from pathlib import Path
import re
import subprocess
import sys

out, rootfs = map(Path, sys.argv[1:])
expected = {"libssl.so.3", "libcrypto.so.3", "libsodium.so.26", "libzstd.so.1", "libc.so"}
for name in ("subscaled", "link-smoke"):
    binary = out / name
    elf = subprocess.run(["readelf", "-l", "-d", str(binary)], check=True,
                         capture_output=True, text=True).stdout
    if "Requesting program interpreter: /lib/ld-musl-aarch64.so.1]" not in elf:
        sys.exit(f"{binary}: expected /lib/ld-musl-aarch64.so.1; use the SmartOS musl toolchain.")
    omitted = (out / "omit-tags").read_text().split()
    expected.discard("libz.so.1")
    if "qrcodes" not in omitted:
        expected.add("libz.so.1")
    # Only the daemon calls Expat (Taildrive's WebDAV bodies); --as-needed drops it elsewhere.
    expected.discard("libexpat.so.1")
    if name == "subscaled" and "drive" not in omitted:
        expected.add("libexpat.so.1")
    expected.discard("libnghttp2.so.14")
    if name == "subscaled" and "serve" not in omitted:
        expected.add("libnghttp2.so.14")
    expected.discard("libyaml-0.so.2")
    if name == "subscaled" and "kube" not in omitted:
        expected.add("libyaml-0.so.2")
    needed = set(re.findall(r"\(NEEDED\).*\[(.*?)\]", elf))
    if needed != expected:
        sys.exit(f"{binary}: NEEDED {sorted(needed)}, expected {sorted(expected)}. "
                 "Link against the SmartOS SDK libraries for the selected feature tags.")
    print(f"{binary}: /lib/ld-musl-aarch64.so.1; NEEDED {', '.join(sorted(needed))}", flush=True)
    args = ["--version"] if name == "subscaled" else []
    result = subprocess.run(["qemu-aarch64", "-L", str(rootfs), str(binary), *args],
                            check=True, capture_output=True, text=True, timeout=30)
    print(result.stdout, end="", flush=True)
    if name == "link-smoke" and ("OpenSSL 3.5.8 " not in result.stdout or
                                  "libsodium 1.0.20\n" not in result.stdout or
                                  "libzstd 1.5.7\n" not in result.stdout):
        sys.exit("Firmware library versions changed; review the dependency pins in tools/Dockerfile.")
