#!/usr/bin/env python3
"""Count staticcheck findings without relaxing any enabled rule."""
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import sys

result = subprocess.run(["staticcheck", "-checks=all", "-f=json", "./..."],
                        capture_output=True, text=True)
counts = Counter()
for line in result.stdout.splitlines():
    diagnostic = json.loads(line)
    location = diagnostic.get("location", {})
    filename = location.get("file", "")
    if not filename or diagnostic["code"] == "compile":
        sys.exit("Fix the staticcheck compilation/toolchain failure:\n" + result.stdout + result.stderr)
    filename = os.path.relpath(filename, "..")
    counts[f"{filename} [{diagnostic['code']}]"] += 1
if result.returncode not in (0, 1) or (result.returncode and not counts):
    sys.exit("Install the pinned staticcheck or fix its input:\n" + result.stdout + result.stderr)
Path("../build/staticcheck.log").write_text(result.stdout + result.stderr)
os.chdir("..")
actual = {key: [count, "Fix this legacy harness diagnostic and shrink the baseline; preserve pinned oracle serialization when replacing deprecated APIs. See build/staticcheck.log."]
          for key, count in counts.items()}
sys.exit(subprocess.run(["python3", "-I", "tools/checks/baseline.py",
                        "tools/checks/go.json", *sys.argv[1:]],
                       input=json.dumps(actual), text=True).returncode)
