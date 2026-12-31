#!/usr/bin/env python3
"""Where prove.py plants violations: a scratch copy of the checkout, and the plants in it."""
from contextlib import contextmanager
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys

# Under build/, which no check scans, so a copy a killed run leaves behind is never read.
SCRATCH = Path("build/prove")


@contextmanager
def scratch_checkout():
    """Run the proofs in a copy of the checkout, so a check running beside them never sees a
    plant and a killed run leaves none in the source tree. The next run removes its copy."""
    root = Path.cwd()
    tree = root / SCRATCH
    if tree.exists():
        shutil.rmtree(tree)
    skip = {"build", ".cache", ".git"}
    shutil.copytree(root, tree, symlinks=True,
                    ignore=lambda d, names: [n for n in names if Path(d) == root and n in skip])
    if (root / ".git").exists():
        # The baseline checks read committed history; git must trust the copy as a checkout.
        (tree / ".git").symlink_to(root / ".git")
        n = int(os.environ.get("GIT_CONFIG_COUNT", "0"))
        os.environ.update({"GIT_CONFIG_COUNT": str(n + 1), f"GIT_CONFIG_KEY_{n}": "safe.directory",
                           f"GIT_CONFIG_VALUE_{n}": str(tree)})
    # Build outputs the proofs plant objects into are copied. The products, which the size and
    # link proofs only read, are linked; anything else the copy builds for itself.
    for outputs in ("symbols", "budget"):
        if (root / "build" / outputs).exists():
            shutil.copytree(root / "build" / outputs, tree / "build" / outputs, symlinks=True)
    for product in (root / "build").glob("*/subscaled"):
        (tree / "build" / product.parent.name).mkdir(parents=True, exist_ok=True)
        for item in ("subscaled", "subscaled.unstripped", "omit-tags"):
            if (product.parent / item).exists():
                (tree / "build" / product.parent.name / item).symlink_to(product.parent / item)
    os.chdir(tree)
    try:
        yield
    finally:
        os.chdir(root)
        shutil.rmtree(tree)


# Ends each line of a plant that the check must name by its line number; unmark strips it.
MARK = "  <-- red"


def unmark(text):
    """text without its MARK suffixes, and the 1-based numbers of the lines that carried one."""
    lines = text.split("\n")
    marked = [number for number, line in enumerate(lines, 1) if line.endswith(MARK)]
    return "\n".join(line.removesuffix(MARK) for line in lines), marked


@contextmanager
def fixture(name, content):
    """Restore exact original bytes even when the assertion or checker fails."""
    path = Path(name)
    original = path.read_bytes() if path.exists() else None
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    try:
        yield path
    finally:
        if original is None:
            path.unlink(missing_ok=True)
        else:
            path.write_bytes(original)


def red(name, command, expected, input_text=None):
    result = subprocess.run(command, input=input_text, capture_output=True, text=True)
    report_red(name, command, expected, result)


def report_red(name, command, expected, result):
    output = result.stdout + result.stderr
    if result.returncode == 0 or expected not in output:
        sys.exit(f"{name}: expected rejection containing {expected!r}, got {result.returncode}. "
                 f"Fix the check or make the plant in prove.py exercise the rule.\n{output}")
    print(f"RED {name}: {shlex.join(command)} -> exit {result.returncode}")
    print(next(line for line in output.splitlines() if expected in line))
