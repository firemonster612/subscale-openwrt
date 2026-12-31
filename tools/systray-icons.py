"""Embed the pinned reference's icons in the systray startup installer."""

from pathlib import Path
import sys

for asset in map(Path, sys.argv[1:]):
    print(f"static const unsigned char systray_{asset.suffix[1:]}[] = {{")
    data = asset.read_bytes()
    for i in range(0, len(data), 16):
        print("    " + ", ".join(map(str, data[i:i + 16])) + ",")
    print("};")
