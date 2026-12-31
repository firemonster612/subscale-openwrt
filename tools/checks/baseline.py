#!/usr/bin/env python3
"""Compare measured violations with reviewed, strictly shrinking exceptions."""
import json
from pathlib import Path
import subprocess
import sys


def committed(revision, name):
    old = subprocess.run(["git", "show", f"{revision}:{name}"], capture_output=True, text=True)
    return json.loads(old.stdout) if old.returncode == 0 else None


def committed_allowlists(revision, directory):
    """Every *-allowlists.json at revision as one table, so a rule moved between files keeps
    its count and only a real raise counts as growth. Their history is read as one, too."""
    names = subprocess.run(
        ["git", "ls-tree", "--name-only", revision, f"{directory}/"],
        check=True, capture_output=True, text=True,
    ).stdout.split()
    merged = {}
    for name in names:
        if name.endswith("-allowlists.json"):
            merged.update(committed(revision, name))
    return merged


path = Path(sys.argv[1])
actual = json.load(sys.stdin)
if sys.argv[2:] == ["--record"]:
    path.write_text(json.dumps(actual, indent=2, sort_keys=True) + "\n")
    sys.exit(0)
expected = json.loads(path.read_text())
errors = []
for key in sorted(actual.keys() | expected.keys()):
    count, remedy = actual.get(key, [0, "Remove this stale exception from " + str(path)])
    allowed = expected.get(key, [0, ""])[0]
    if count != allowed:
        errors.append(f"{key}: measured {count}, baseline {allowed}. {remedy}")
# Check both uncommitted edits and the last two committed versions: committing a
# larger baseline must not turn a rejected local change into a passing CI run.
allowlist = path.name.endswith("-allowlists.json")
history = []
if Path(".git").exists():
    history = subprocess.run(
        ["git", "log", "-2", "--format=%H", "--",
         f"{path.parent}/*-allowlists.json" if allowlist else str(path)],
        check=True, capture_output=True, text=True,
    ).stdout.splitlines()
elif expected:
    errors.append(f"{path}: use a git checkout to verify this baseline. Baselines may only shrink.")
versions = [expected]
for revision in history:
    old = committed_allowlists(revision, path.parent) if allowlist else committed(revision, path)
    if old is not None:
        versions.append(old)
for newer, older in zip(versions, versions[1:]):
    for key, (count, _) in newer.items():
        if count > older.get(key, [0, ""])[0]:
            errors.append(f"{path}: {key} grew. Fix the violation; baselines may only shrink.")
if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)
print(f"{path}: {sum(v[0] for v in actual.values())} existing violations, {len(actual)} entries")
