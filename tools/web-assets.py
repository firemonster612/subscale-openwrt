"""Embed the pinned web client bundle as read-only bytes."""

from pathlib import Path
import sys

for filename in map(Path, sys.argv[1:]):
    name = filename.suffix
    if name == ".zst":
        name = filename.with_suffix("").suffix
    name = "font" if filename.suffix == ".woff2" else name[1:]
    print(f"static const unsigned char web_asset_{name}[] = {{")
    data = filename.read_bytes()
    for offset in range(0, len(data), 16):
        print("    " + ", ".join(map(str, data[offset:offset + 16])) + ",")
    print("};")
