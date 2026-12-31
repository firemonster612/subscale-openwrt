#!/usr/bin/env python3
"""Gate product flash bytes and aarch64 non-LTO module text/BSS budgets."""
from collections import defaultdict
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).parents[1]))
from tables import profile_names

# The project owner's limit on stripped balanced (router) bytes, excluding shared libraries,
# and the eco tier's, measured at 517,504 bytes when set. The max tier has no ceiling.
ROUTER_CEILING = 660000
ECO_CEILING = 530000
CEILINGS = {"balanced": ROUTER_CEILING, "eco": ECO_CEILING}


def sections(binary):
    # Berkeley text includes read-only tables and unwind data, which also use flash.
    output = subprocess.run(["size", "-B", str(binary)], check=True,
                            capture_output=True, text=True).stdout
    fields = output.splitlines()[1].split()
    return int(fields[0]), int(fields[2])


def flash(binary):
    """Stripped product bytes, or x86_64 text without the SDK."""
    if binary.parent.name.startswith("sos-aarch64"):
        return binary.stat().st_size, "stripped bytes"
    return sections(binary)[0], "text bytes (SDK fallback)"


if sys.argv[1:2] == ["--size"]:
    # --size BINARY...: every binary's size; each tier with a ceiling is gated, but only as an
    # aarch64 product: the x86_64 fallback text is reported, not gated.
    over = []
    for binary in map(Path, sys.argv[2:]):
        value, label = flash(binary)
        tier = (binary.parent / "build-profile").read_text().strip()
        ceiling = CEILINGS.get(tier)
        if ceiling and not binary.parent.name.startswith("sos-aarch64"):
            print(f"{binary}: {value} {label}; SKIP {tier} ceiling (SDK absent)", flush=True)
            continue
        print(f"{binary}: {value} {label}" + (f"; ceiling {ceiling}" if ceiling else ""), flush=True)
        if ceiling and value > ceiling:
            over.append(tier)
    if over:
        sys.exit(f"Over the {', '.join(over)} ceiling: reduce code or fixed storage, or omit more "
                 "in tools/profiles.txt.")
    sys.exit(0)

mode = sys.argv[1]
if mode not in ("sos-aarch64", "x86_64"):
    sys.exit("Use make budgets to select the SDK or CI fallback measurements.")
path = Path("tools/checks/budget.txt")
measured = defaultdict(int)
if mode == "sos-aarch64":
    binary = Path("build/sos-aarch64/subscaled")
    measured["sos-aarch64.binary"] = binary.stat().st_size
    measured["sos-aarch64.text"] = sections(binary.with_name("subscaled.unstripped"))[0]
    # Each profile's binary; module budgets below are the full build's.
    for profile in profile_names("tools/profiles.txt"):
        if profile != "max":
            measured[f"sos-aarch64-{profile}.binary"] = \
                Path(f"build/sos-aarch64-{profile}/subscaled").stat().st_size
    objroot = Path("build/budget/sos-aarch64")
    objects = sorted((objroot / "src").rglob("*.o"))
    if not objects:
        sys.exit("Build SDK non-LTO objects with make budget-objects before checking budgets.")
    for obj in objects:
        if not obj.relative_to(objroot).with_suffix(".c").exists():
            continue
        text_bytes, bss_bytes = sections(obj)
        measured[f"{obj.parent.name}.text"] += text_bytes
        measured[f"{obj.parent.name}.bss"] += bss_bytes
    # Include zero budgets, so a module's first mutable allocation cannot slip through.
    for module in Path("src").iterdir():
        if module.is_dir():
            measured.setdefault(f"{module.name}.text", 0)
            measured.setdefault(f"{module.name}.bss", 0)
else:
    print("NOTE: SDK absent; SDK module budgets skipped, gating x86_64-musl text only.")
measured["x86_64.text"] = sections(Path("build/x86_64-musl/subscaled"))[0]
if sys.argv[2:] == ["--record"]:
    if mode != "sos-aarch64":
        sys.exit("Rebaseline with the SmartOS SDK mounted to retain the primary product record.")
    path.write_text("# SmartOS aarch64 bytes; non-LTO module text/BSS; x86_64-musl fallback text.\n" +
                    "".join(f"{key} {value}\n" for key, value in sorted(measured.items())))
    sys.exit(0)
# Editing the working copy alone cannot buy room: the committed budget is the gate.
committed = subprocess.run(["git", "show", f"HEAD:{path}"], capture_output=True, text=True)
text = committed.stdout if committed.returncode == 0 else path.read_text()
budgets = {k: int(v) for k, v in (line.split() for line in text.splitlines()
                                if line and not line.startswith("#"))}
keys = measured.keys() | budgets.keys()
if mode != "sos-aarch64":
    keys = {"x86_64.text"}
errors = []
for key in sorted(keys):
    value, budget = measured.get(key, 0), budgets.get(key, 0)
    if key not in measured or key not in budgets or value * 100 > budget * 102:
        errors.append(f"{key}: {value} bytes, committed budget {budget}. Reduce storage/code or commit a reviewed budget.txt update with this change.")
if errors:
    sys.exit("\n".join(errors))
print(f"{mode}: {len(measured)} budgets passed")
