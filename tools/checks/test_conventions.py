"""Matchers for the conventions test code shares: test entry points kept out of other
modules, stdio through fmt, servers through test/support/listener.h, and fixture headers that
prefix their names with the header's stem."""
from pathlib import Path
import re

TEST_FLOAT_PRINTF = (
    "test/crypto/bench_crypto.c",  # Floating-point throughput and timing rows.
    "test/os/bench_system.c",  # Floating-point timing, throughput and batching rows.
    "test/wg/unit_wg_fleet.c",  # Floating-point handshakes per second.
)
MODULES = {path.name for path in Path("src").iterdir() if path.is_dir()}
DECLARED = re.compile(r"([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)*(?=[=,;(]|$)")
FUNCTION_BODY = re.compile(r"^[^{]*\)\s*\{")
TAG = re.compile(r"^\s*(?:typedef\s+)?(?P<kind>struct|enum|union)\s+(?P<name>\w+)?\s*\{")
KEYWORDS = {"static", "inline", "const", "volatile", "extern", "struct", "enum", "union",
            "unsigned", "signed", "int", "char", "void", "long", "short", "_Noreturn", "typedef"}


def foreign_test_entry(source, path):
    """A module's test entry points, its <m>_testing.h and <m>_test_* functions, named in
    another module's source."""
    pattern = (r'^[ \t]*#\s*include\s*"(?P<header>\w+)/(?P=header)_testing\.h"'
               r"|\b(?P<call>[a-z0-9]+)_test_\w+\s*\(")
    for match in re.finditer(pattern, source, re.M):
        module = match["header"] or match["call"]
        if module in MODULES and module != path.parts[1]:
            yield match


def test_stdio(source, path):
    allow_float = path.as_posix() in TEST_FLOAT_PRINTF
    for match in re.finditer(r"\b(?P<name>printf|puts|snprintf|fprintf|dprintf|fopen)\s*\(", source):
        if allow_float and match["name"] == "printf":
            fmt = re.match(r'\s*(?:"(?:\\.|[^"\\])*"\s*)*', source[match.end():], re.S)[0]
            specs = re.findall(r"%%|%(?:\.\d+)?f", fmt)
            if any(spec != "%%" for spec in specs):
                continue
        yield match


def raw_listener(code, _path):
    """Each bind call in a file that also calls listen. A file that defines bind, to stand in
    for the kernel, does not call it there."""
    if re.search(r"(?<![\w.>])listen\s*\(", code):
        yield from re.finditer(r"(?<![\w.>])(?<!int )bind\s*\(", code)


def file_scope(code):
    """Each declaration at file scope without its body, with its original source span."""
    statement, start, depth = [], 0, 0
    for index, char in enumerate(code):
        if depth == 0 and not statement:
            start = index
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
        if depth == 0 or char == "{" and depth == 1:
            statement.append(char)
        if depth == 0 and (char == ";" or char == "}" and FUNCTION_BODY.search("".join(statement))):
            yield "".join(statement), start, index + 1
            statement = []


def declared_names(code):
    """The macros, functions, variables, tags and enum constants code declares at file scope,
    with offsets. A function defined without static, such as a libc call a test replaces,
    has the linker's name and is left out."""
    for match in re.finditer(r"^[ \t]*#[ \t]*define[ \t]+(\w+)", code, re.M):
        yield match[1], match.start(1)
    declarations = re.sub(r"^[ \t]*#.*$", lambda m: " " * len(m[0]), code, flags=re.M)
    for text, start, end in file_scope(declarations):
        tag = TAG.match(text)
        if tag and tag["name"]:
            yield tag["name"], start + tag.start("name")
        if tag and tag["kind"] == "enum":
            body_start = start + tag.end() - 1
            body_end = declarations.rfind("}", body_start, end)
            for constant in re.finditer(r"[{,]\s*([A-Za-z_]\w*)", declarations[body_start:body_end]):
                yield constant[1], body_start + constant.start(1)
        head = text[text.rfind("}") + 1:] if tag else re.sub(r"\{.*", "", text, flags=re.S)
        if "(" in head and not head.lstrip().startswith("static"):
            continue
        head = re.sub(r"\([^()]*(?:\([^()]*\)[^()]*)*\)", "(", head, count=1)
        for name in DECLARED.finditer(re.sub(r"=[^,;]*", "=", head)):
            if name[1] not in KEYWORDS:
                yield name[1], start + name.start(1)


def fixture_names(code, path):
    """Each file-scope name in a fixture header that does not start with the header's stem,
    the file name without _fixture.h, in either case."""
    stem = path.name.removesuffix(".h").removesuffix("_fixture").lower()
    for name, offset in declared_names(code):
        lowered = name.lower()
        if lowered == stem or lowered.startswith(stem + "_") \
                or re.fullmatch(r"SUBSCALE_TEST_\w+_H", name) \
                or name.startswith(("__wrap_", "__real_")):
            continue
        yield re.compile(re.escape(name)).search(code, offset)
