#!/usr/bin/env python3
"""Scan source and docs for violations of the ownership rules."""
from bisect import bisect_right
from fnmatch import fnmatchcase
import json
from pathlib import Path
import re
import subprocess
import sys

if __name__ == "__main__":
    sys.path[:0] = [str(Path(__file__).parent), str(Path(__file__).parents[1])]

from allowlist import check_allowlists
from c_source import C_CONTINUED_TOKENS, GO_TOKENS, blank, source_views
from single_owner_rules import RULES, TEST_FLOAT_PRINTF, View


COMMENT = re.compile(r"<!--.*?-->", re.S)


def scan(path, rules, unused):
    text = path.read_text()
    if path.suffix == ".md":
        clean = COMMENT.sub(blank, text)
        code, starts, ends = clean, [], []
    else:
        clean, code, starts, ends = source_views(
            text, GO_TOKENS if path.suffix == ".go" else C_CONTINUED_TOKENS)
    views = {
        View.CODE: code,
        View.RAW: text,
        View.CLEAN: clean,
        View.OUTSIDE_LITERALS: clean,
    }
    failed = False
    for rule, allowed in rules:
        source = views[rule.view]
        matches = (rule.pattern(source, path) if callable(rule.pattern)
                   else re.finditer(rule.pattern, source, re.M))
        for match in matches:
            start = match.start()
            index = bisect_right(starts, start) - 1
            if rule.view is View.OUTSIDE_LITERALS and index >= 0 and starts[index] < start < ends[index]:
                continue
            if allowed:
                unused.difference_update((rule.name, glob) for glob in allowed)
                break
            line = text.count("\n", 0, start) + 1
            print(f"single-owner {rule.name}: {path}:{line}: {rule.remedy}", file=sys.stderr)
            failed = True
    return failed


def allowed_files(glob):
    prefix = re.split(r"[*?\[]", glob, maxsplit=1)[0]
    candidates = ((Path(glob),) if prefix == glob
                  else Path(prefix.rpartition("/")[0]).rglob("*"))
    return {path for path in candidates if fnmatchcase(path.as_posix(), glob) and path.is_file()}


def report_stale(unused):
    unused = sorted(unused)
    for name, glob in unused:
        print(f"single-owner {name}: {glob}: Delete this stale allowed entry.", file=sys.stderr)
    return bool(unused)


def check_rule_allowlists():
    counts = {rule.name: len(rule.allowed) for rule in RULES}
    counts["test-float-printf"] = len(TEST_FLOAT_PRINTF)
    return check_allowlists("owner", counts)


def check(sources, go_sources):
    docs = list(Path().glob("*.md"))
    for root in ("docs", "harness", "packaging", "src", "test", "tools"):
        docs.extend(Path(root).rglob("*.md"))
    rules = [rule for rule in RULES if rule.view is not View.AST]
    unused = {(rule.name, glob) for rule in rules for glob in rule.allowed}
    allowed = {glob: allowed_files(glob) for glob in {glob for _, glob in unused}}
    failed = False
    for path in sorted({*sources, *go_sources, *docs}.union(*allowed.values())):
        name = path.as_posix()
        checks = []
        for rule in rules:
            entries = [glob for glob in rule.allowed if path in allowed[glob]]
            if entries or any(fnmatchcase(name, glob) for glob in rule.applies):
                checks.append((rule, entries))
        if checks:
            failed = scan(path, checks, unused) or failed
    return report_stale(unused) or failed


def check_go():
    rules = [rule for rule in RULES if rule.view is View.AST]
    # Run the same AST matcher on each allowed entry with a tagged diagnostic.
    probes = {f"Allowed match {rule.name} {glob}": (rule, glob)
              for rule in rules for glob in rule.allowed}
    config = [vars(rule) for rule in rules] + [
        dict(vars(rule), applies=(glob,), allowed=(), remedy=tag)
        for tag, (rule, glob) in probes.items()]
    result = subprocess.run(["go", "run", "tools/checks/go_ownership.go", "tools/checks/go_sources.go"],
                            input=json.dumps(config), text=True, stderr=subprocess.PIPE)
    lines = result.stderr.splitlines(keepends=True)
    found = {line.rstrip().rpartition(": ")[2] for line in lines} & probes.keys()
    errors = [line for line in lines if line.rstrip().rpartition(": ")[2] not in found]
    status = result.returncode
    if status == 1 and found and errors == ["exit status 1\n"]:
        errors, status = [], 0
    sys.stderr.writelines(errors)
    stale = report_stale((rule.name, glob) for tag, (rule, glob) in probes.items() if tag not in found)
    return status or stale


if __name__ == "__main__":
    sys.exit(check_go())
