#!/usr/bin/env python3
"""Fail when a file a formal check covers has changed since that check last passed.

Each sync.json beside the checks maps a check's name to the command that runs it and the SHA-256
of every file it covers, itself included. --record NAME... writes the current hashes; do that
only after the command passed and the model or proof still describes the code."""
import hashlib
import json
from pathlib import Path
import sys

SYNC = [Path("docs/formal/sync.json"), Path("tools/cbmc/sync.json")]


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest() if Path(path).exists() else "missing"


def main(names):
    tables = {path: json.loads(path.read_text()) for path in SYNC}
    known = {name for table in tables.values() for name in table}
    if unknown := set(names) - known:
        sys.exit(f"formal-sync: no check named {', '.join(sorted(unknown))} in "
                 f"{' or '.join(map(str, SYNC))}")
    stale = 0
    for path, table in tables.items():
        for name, check in table.items():
            changed = [f for f, recorded in check["files"].items() if digest(f) != recorded]
            if name in names:
                if gone := [f for f in check["files"] if not Path(f).exists()]:
                    sys.exit(f"formal-sync: {name} lists missing {', '.join(gone)}; update {path}")
                check["files"] = {f: digest(f) for f in check["files"]}
            elif changed and not names:
                stale = 1
                print(f"formal-sync: {', '.join(changed)} changed since {name} last passed. Update "
                      f"it to match the code, run tools/dev {check['run']}, then "
                      f"python3 -I tools/checks/formal_sync.py --record {name}", file=sys.stderr)
        if names:
            path.write_text(json.dumps(table, indent=2) + "\n")
    return stale


if __name__ == "__main__":
    if sys.argv[1:] and (sys.argv[1] != "--record" or not sys.argv[2:]):
        sys.exit(f"usage: {sys.argv[0]} [--record NAME...]")
    sys.exit(main(sys.argv[2:]))
