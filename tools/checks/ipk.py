#!/usr/bin/env python3
"""Prove the router package against the firmware's stock tailscale package and libraries.

Usage: ipk.py IPK_DIR GATED_BINARY SDK_PACKAGES ROOTFS

The stock package in SDK_PACKAGES is the contract: the same archive layout, file set, modes,
symlink, conffiles, keep list, maintainer scripts, Provides and config options. Depends must
include the stock Depends, runtime helpers and the packages shipping each NEEDED library.
The packaged binary must be GATED_BINARY, which ipk-verify size-gates,
and it runs under qemu against the firmware rootfs, reporting the stamped version.
"""
import gzip
import io
import json
import re
import subprocess
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1]))
from openwrt_dependencies import runtime_dependencies

ipk_dir, gated, packages, rootfs = map(Path, sys.argv[1:])
failures = []


def check(ok, message):
    if not ok:
        failures.append(message)


def unpack(path):
    """An ipk's members in archive order, and their bytes by name."""
    with tarfile.open(path, "r:gz") as outer:
        names = outer.getnames()
        return names, {name: outer.extractfile(name).read() for name in names}


def entries(data):
    """A gzipped tar's entries: name -> (type, mode, link target), and file contents."""
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        shape = {m.name: (m.type, m.mode, m.linkname) for m in tar}
        files = {m.name: tar.extractfile(m).read() for m in tar if m.isfile()}
    return shape, files


def control_fields(text):
    """opkg control fields; a line starting with a space continues the previous field."""
    fields, key = {}, None
    for line in text.splitlines():
        if line.startswith(" ") and key:
            fields[key] += "\n" + line
            continue
        match = re.fullmatch(r"([A-Za-z][A-Za-z0-9-]*): ?(.*)", line)
        check(match is not None, f"control: unparsable line {line!r}")
        if match:
            key = match[1]
            check(key not in fields, f"control: duplicate field {key}")
            fields[key] = match[2]
    return fields


def listed(value):
    return [item.strip() for item in value.split(",") if item.strip()]


def order(c):
    """dpkg's character weight: ~ sorts before the end, letters before other symbols."""
    return 0 if c == "" or c.isdigit() else -1 if c == "~" else ord(c) if c.isalpha() else ord(c) + 256


def verrevcmp(a, b):
    """dpkg's and opkg's comparison of version parts: non-digit runs, then numbers."""
    while a or b:
        while (a[:1] and not a[0].isdigit()) or (b[:1] and not b[0].isdigit()):
            if order(a[:1]) != order(b[:1]):
                return order(a[:1]) - order(b[:1])
            a, b = a[1:], b[1:]
        da, db = re.match(r"\d*", a)[0], re.match(r"\d*", b)[0]
        if int(da or 0) != int(db or 0):
            return int(da or 0) - int(db or 0)
        a, b = a[len(da):], b[len(db):]
    return 0


def newer(ours, stock):
    def split(version):
        epoch, _, rest = version.rpartition(":")
        upstream, _, revision = rest.rpartition("-")
        return int(epoch or 0), upstream, revision
    (e1, u1, r1), (e2, u2, r2) = split(ours), split(stock)
    return (e1 - e2 or verrevcmp(u1, u2) or verrevcmp(r1, r2)) > 0


def uci_options(text):
    return dict(re.findall(r"^\s*option\s+(\S+)\s+'([^']*)'", text.decode(), re.M))


def providers():
    """soname -> firmware package, from the library packages' file lists."""
    found = {}
    for path in sorted(packages.glob("lib*.ipk")) + sorted(packages.glob("zlib_*.ipk")):
        _, members = unpack(path)
        name = control_fields(entries(members["./control.tar.gz"])[1]["./control"].decode())["Package"]
        for member in entries(members["./data.tar.gz"])[0]:
            if re.fullmatch(r"\./(usr/)?lib/[^/]+\.so[.0-9]*", member):
                found.setdefault(Path(member).name, name)
    return found


[ipk] = ipk_dir.glob("*.ipk")
stock_ipk = max(packages.glob("tailscale_*.ipk"))
names, members = unpack(ipk)
stock_names, stock_members = unpack(stock_ipk)
check(names == stock_names == ["./debian-binary", "./data.tar.gz", "./control.tar.gz"],
      f"archive members {names}, stock {stock_names}")
check(members["./debian-binary"] == b"2.0\n", "debian-binary is not 2.0")

control_shape, control = entries(members["./control.tar.gz"])
stock_control_shape, stock_control = entries(stock_members["./control.tar.gz"])
check(control_shape == stock_control_shape, f"control.tar.gz {control_shape}, stock {stock_control_shape}")
for name in ("./conffiles", "./postinst", "./prerm"):
    check(control.get(name) == stock_control[name], f"{name} differs from the stock package's")

fields = control_fields(control["./control"].decode())
stock_fields = control_fields(stock_control["./control"].decode())
for key in ("Package", "Provides", "Architecture", "Section"):
    check(fields.get(key) == stock_fields[key], f"{key}: {fields.get(key)!r}, stock {stock_fields[key]!r}")
for key in ("Version", "Depends", "Installed-Size", "Description"):
    check(bool(fields.get(key)), f"control lacks {key}")
check(newer(fields["Version"], stock_fields["Version"]),
      f"Version {fields['Version']} does not upgrade stock {stock_fields['Version']}")

shape, files = entries(members["./data.tar.gz"])
stock_shape, stock_files = entries(stock_members["./data.tar.gz"])
check(shape == stock_shape, "data.tar.gz entries differ from the stock package's:\n  "
      + "\n  ".join(f"{n}: {shape.get(n)} stock {stock_shape.get(n)}"
                     for n in sorted(set(shape) | set(stock_shape)) if shape.get(n) != stock_shape.get(n)))
check(fields["Installed-Size"] == str(len(gzip.decompress(members["./data.tar.gz"]))),
      "Installed-Size is not the unpacked data size")
check(files.get("./lib/upgrade/keep.d/tailscale") == stock_files["./lib/upgrade/keep.d/tailscale"],
      "keep.d/tailscale differs from the stock package's")
check(uci_options(files["./etc/config/tailscale"]) == uci_options(stock_files["./etc/config/tailscale"]),
      "/etc/config/tailscale options differ from the stock defaults")
check(files["./usr/sbin/tailscaled"] == gated.read_bytes(), f"usr/sbin/tailscaled is not {gated}, the size-gated binary")

root = ipk_dir / "unpacked"
with tarfile.open(fileobj=io.BytesIO(members["./data.tar.gz"]), mode="r:gz") as tar:
    # An absolute link is already a failure above; extracting it would raise instead.
    tar.extractall(root, [m for m in tar if not m.linkname.startswith("/")], filter="data")
elf = subprocess.run(["readelf", "-d", str(root / "usr/sbin/tailscaled")],
                     check=True, capture_output=True, text=True).stdout
needed = re.findall(r"\(NEEDED\).*\[(.*?)\]", elf)
found = providers()
missing = [lib for lib in needed if lib not in found]
check(not missing, f"no firmware library package ships {missing}")
runtime = runtime_dependencies(ipk_dir.name)
expected = listed(stock_fields["Depends"]) + list(runtime) + [found[lib] for lib in needed if lib in found]
depends = listed(fields["Depends"])
check(len(depends) == len(set(depends)) and set(depends) == set(expected),
      f"Depends {depends}, expected {sorted(set(expected))}")
for package in runtime:
    check(any(path.is_file() for path in packages.rglob(f"{package}_*.ipk")),
          f"no firmware package ships {package}")

for script in ("etc/init.d/tailscale", "usr/libexec/tailscaled"):
    for tool in (["sh", "-n"], ["shellcheck"]):
        result = subprocess.run([*tool, str(root / script)], capture_output=True, text=True)
        check(result.returncode == 0, f"{' '.join(tool)} {script}:\n{result.stdout}{result.stderr}")

# The version the reference reports when the packages feed stamps it, from this package's
# PKG_VERSION-PKG_RELEASE (1.104.7+u1-1): mk/build.mk's OPENWRT_VERSION rule, derived again here.
upstream, port, release = re.fullmatch(r"(\d+\.\d+\.\d+)\+(u\d+)-r(\d+)", fields["Version"]).groups()
long_version = f"{upstream}-{release} (OpenWrt; Subscale {port})"
want = {"--version": f"{upstream}\n  long version: {long_version}\n  go version: none\n"}
want["version"] = want["--version"]
want["version --json"] = {"majorMinorPatch": upstream, "short": upstream, "long": long_version}


def qemu(argv):
    result = subprocess.run(["qemu-aarch64", "-L", str(rootfs), str(root / argv[0]), *argv[1:]],
                            capture_output=True, text=True, timeout=30)
    check(result.returncode == 0, f"{' '.join(argv)} under qemu: exit {result.returncode}\n{result.stderr}")
    return result.stdout


for argv in (["usr/sbin/tailscaled", "--version"], ["usr/sbin/tailscale", "version"],
             ["usr/sbin/tailscale", "version", "--json"]):
    key = " ".join(argv[1:])
    got = qemu(argv)
    print(f"qemu {' '.join(argv)}: {got.splitlines()[:1]}", flush=True)
    if key.endswith("--json"):
        try:
            got = json.loads(got)
            check(isinstance(got.pop("cap", None), int), f"{' '.join(argv)}: no integer cap")
        except (ValueError, AttributeError):
            pass
    check(got == want[key], f"{' '.join(argv)} under qemu printed {got!r}, want {want[key]!r}")

if failures:
    sys.exit("\n".join(failures) + "\nFix tools/ipk.sh or packaging/openwrt/subscale so the "
             "package matches the firmware's stock tailscale package.")
print(f"{ipk}: {fields['Version']}, {ipk.stat().st_size} bytes; Depends: {fields['Depends']}")
