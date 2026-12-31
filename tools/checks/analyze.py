#!/usr/bin/env python3
"""Run clang-tidy or GCC's analyzer and count reviewed diagnostics per file/rule."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import subprocess
import sys

mode = sys.argv[1]
out = Path("build") / mode
out.mkdir(parents=True, exist_ok=True)
# third_party/ is unmodified upstream code, excluded from tidy and analyzer checks.
sources = sorted(Path("src").rglob("*.c"))
if mode == "tidy":
    sources += sorted(Path("test").glob("*/*.c"))


def analyze(source):
    if mode == "tidy":
        command = ["clang-tidy", "--quiet", "-p", ".", str(source)]
        if source.parts[0] == "test":
            command += ["--checks=-*,readability-function-size",
                        "--header-filter=^(/work/)?test/"]
    else:
        command = ["/opt/musl-x86_64/bin/musl-gcc", "-std=c11", "-Os", "-Wall", "-Wextra",
                   "-Werror", "-fanalyzer", "-fno-lto", "-fdiagnostics-format=json", "-Isrc",
                   "-Ibuild/x86_64-musl/generated",
                   "-Isrc/netstack", "-Ithird_party/lwip/src/include",
                   *(["-DUTS_DATAPATH_PIPELINE"] if source.parts[1] == "pipe" else []),
                   "-c", str(source), "-o", str(out / (source.stem + ".o"))]
    result = subprocess.run(command, capture_output=True, text=True)
    log = result.stdout + result.stderr
    (out / (source.stem + ".log")).write_text(log)
    counts = Counter()
    if mode == "tidy":
        diagnostics = list(re.finditer(
            r"(?:^|\n)([^\n]+?):\d+:\d+: (?:warning|error): ([^\n]*) \[([^\]]+)\]",
            log,
        ))
        for i, diagnostic in enumerate(diagnostics):
            filename, message, checks = diagnostic.groups()
            filename = os.path.relpath(filename)
            end = diagnostics[i + 1].start() if i + 1 < len(diagnostics) else len(log)
            notes = re.findall(r": note: ([^\n]+)", log[diagnostic.end():end])
            for check in checks.split(","):
                check = check.strip()
                if check == "-warnings-as-errors":
                    continue
                # libnghttp2 fixes the data-provider callbacks' arity. Their line and nesting
                # limits still count.
                if (check == "readability-function-size"
                        and notes == ["7 parameters (threshold 6)"]
                        and any(filename == source and message.startswith(f"function '{callback}' ")
                                for source, callback in (
                                    ("src/serve/serve_h2_response.c", "read_response_data"),
                                    ("src/serve/serve_h2_backend.c", "read_request_data"),
                                ))):
                    continue
                counts[f"{filename} [{check}]"] += 1
        # clang-diagnostic-error means a broken compile command/header, never a baseline.
        if "clang-diagnostic-error" in log or (result.returncode and not diagnostics):
            raise RuntimeError(f"{source}: fix the compilation error or install clang-tidy.\n{log}")
    else:
        for diagnostic in json.loads(result.stderr or "[]"):
            if diagnostic["kind"] not in ("warning", "error"):
                continue
            option = diagnostic.get("option", "").replace("-Werror=analyzer-", "-Wanalyzer-")
            if not option.startswith("-Wanalyzer-"):
                raise RuntimeError(f"{source}: fix the compiler error.\n{log}")
            filename = diagnostic["locations"][0]["caret"]["file"]
            counts[f"{filename} [{option}]"] += 1
        if result.returncode and not counts:
            raise RuntimeError(f"{source}: analyzer did not complete. Fix the compiler failure "
                               f"in the following output and rerun make analyze.\n{log}")
    return counts

counts = Counter()
# Bound memory use on the dev machine; output and counts remain deterministic.
with ThreadPoolExecutor(max_workers=min(4, os.cpu_count() or 1)) as pool:
    for result in pool.map(analyze, sources):
        counts.update(result)
remedy = ("Fix the diagnostic, remove unused includes, or split the function; "
          "shrink this baseline after fixing legacy code. See build/" + mode + "/<file>.log.")
actual = {key: [count, remedy] for key, count in counts.items()}
print(f"{mode}: {sum(counts.values())} diagnostics; top rules:", flush=True)
top = Counter()
for key, count in counts.items():
    top[key.split("[")[-1].rstrip("]")] += count
for rule, count in top.most_common(8):
    print(f"  {rule}: {count}", flush=True)
sys.exit(subprocess.run(["python3", "-I", "tools/checks/baseline.py",
                        f"tools/checks/{mode}.json", *sys.argv[2:]],
                       input=json.dumps(actual), text=True).returncode)
