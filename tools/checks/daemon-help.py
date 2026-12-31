#!/usr/bin/env python3
"""Compare the daemon's help byte for byte with the pinned Linux reference.

Arguments, both optional: the reference tailscaled and ours, for builds with omitted features."""
import difflib
import subprocess
import sys

ref = sys.argv[1] if len(sys.argv) > 1 else "/opt/ref/tailscaled"
ours = sys.argv[2] if len(sys.argv) > 2 else "build/x86_64-musl/subscaled"
argv = ["/opt/ref/tailscaled", "--help"]
reference = subprocess.run(argv, executable=ref, capture_output=True, check=True)
actual = subprocess.run(argv, executable=ours, capture_output=True)
if (actual.returncode, actual.stdout, actual.stderr) != (0, reference.stdout, reference.stderr):
    for name in ("stdout", "stderr"):
        sys.stderr.writelines(difflib.unified_diff(
            getattr(reference, name).decode().splitlines(True),
            getattr(actual, name).decode().splitlines(True),
            fromfile=f"reference {name}", tofile=f"ours {name}"))
    sys.exit(f"Daemon help differs (exit {actual.returncode}). Update daemon flags in "
             "src/app/daemon.c and regenerate the help with make daemon-usage.")
print(f"daemon --help of {ours} matches {ref} byte for byte")
