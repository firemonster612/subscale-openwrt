"""Find lifecycle state writes and their transition functions in formatted C."""
from dataclasses import dataclass
from functools import cache
from pathlib import Path
import re

from c_source import STRUCT_DECL, blank_code, member_writes, typed_names


FUNCTION = re.compile(r"^[A-Za-z_][\w \t*]*?\b(?P<name>\w+)\s*"
                      r"\((?P<params>[^;{}]*)\)\s*\{", re.M)
BRACES = re.compile(r"[{}]")
STATE_SET = re.compile(r"\b(?:(?P<receiver>[A-Za-z_]\w*)\s*(?:->|\.)\s*)?"
                       r"(?P<field>[A-Za-z_]\w*)\s*=\s*"
                       r"(?:\(\s*\w+\s*\)\s*)?(?P<value>\w+)\s*;")


def functions(code):
    """Yield a definition's header match and body end offset."""
    for header in FUNCTION.finditer(code):
        depth = 1
        for brace in BRACES.finditer(code, header.end()):
            depth += 1 if brace[0] == "{" else -1
            if depth == 0:
                yield header, brace.start()
                break


@dataclass(frozen=True)
class Transition:
    path: Path
    name: str
    tag: str | None
    field: str
    checked: bool


def transitions(code, path):
    if "_enter" not in code:
        return
    for header, end in functions(code):
        if not header["name"].endswith("_enter"):
            continue
        # The last parameter names the successor written by the transition.
        next_state = re.search(r"\b(\w+)\s*$", header["params"])
        if not next_state:
            continue
        params = {m["name"]: m["tag"] for m in STRUCT_DECL.finditer(header["params"])}
        checked = re.search(r"\blifecycle_check\s*\(", code[header.end():end]) is not None
        for write in STATE_SET.finditer(code, header.end(), end):
            tag = params.get(write["receiver"])
            if (tag or not write["receiver"]) and (
                write["value"] == next_state[1] or
                write["field"] in ("state", "phase", "mode", "lifetime")
            ):
                yield Transition(path, header["name"], tag, write["field"], checked)


@cache
def product_transitions():
    return tuple(state for path in sorted(Path("src").rglob("*"))
                 if path.suffix in (".c", ".h")
                 for state in transitions(blank_code(path.read_text()), path))


def lifecycle_writes(code, path):
    fields = [state for state in product_transitions()
              if state.tag and state.field in code
              and (state.path.parent == path.parent or state.tag in code)]
    if not fields:
        return
    definitions = list(functions(code))
    top = []
    offset = 0
    for header, end in definitions:
        top.append(code[offset:header.start()])
        offset = end + 1
    top.append(code[offset:])
    global_decls = "".join(top)
    for state in fields:
        names = typed_names(global_decls, {state.tag})
        for header, end in definitions:
            if path == state.path and header["name"] == state.name:
                continue
            local_names = typed_names(code[header.start():end], {state.tag})
            yield from member_writes(code, names | local_names, state.field, header.end(), end,
                                     expression_receivers=True)
