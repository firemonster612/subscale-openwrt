"""Run the shrink-only gate on measured violations and allowlist sizes."""
import json
import subprocess


def check_baseline(name, measured, args=()):
    return subprocess.run(
        ["python3", "-I", "tools/checks/baseline.py", f"tools/checks/{name}.json", *args],
        input=json.dumps(measured), text=True,
    ).returncode


def check_allowlists(group, counts):
    remedy = "Remove an exception or update this baseline to match a smaller count."
    measured = {name: [count, remedy] for name, count in counts.items() if count}
    return check_baseline(f"{group}-allowlists", measured)
