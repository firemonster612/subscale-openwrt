#!/usr/bin/env python3
"""Emit clang's compilation database from Make's actual source and flag lists."""
import json
from pathlib import Path
import sys

split = sys.argv.index("--")
flags, sources = sys.argv[1:split], sys.argv[split + 1:]
root = Path.cwd()
# The desktop tier's pipeline is built only with its flag; its files are checked with it on.
PIPELINE = ("src/pipe/", "test/pipe/")


def arguments(source):
    pipeline = ["-DUTS_DATAPATH_PIPELINE"] if source.startswith(PIPELINE) else []
    return [*flags, *pipeline, "-c", source, "-o", f"build/tidy/{Path(source).stem}.o"]


Path("compile_commands.json").write_text(json.dumps([
    {"directory": str(root), "file": str(root / source), "arguments": arguments(source)}
    for source in sources
], indent=2) + "\n")
