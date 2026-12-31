#!/usr/bin/env python3
"""Check how features are left out of a build (AGENTS.md, "Feature tags"):

body       no UTS_OMIT_<TAG> in a preprocessor condition inside a function body; a table
           initializer's rows may be guarded.
stub       a UTS_OMIT_ guard around table rows, or at file scope in a .c file, keeps code
           out and has no branch for the omitted build: the stubs live in the feature's header.
whole-file no .c file whose whole body sits inside one UTS_OMIT_ guard.
table      tools/featurefiles.txt matches files that exist; a listed .c file has no guard for
           its own tag; a file that defines a function its header declares under UTS_OMIT_<TAG> is
           listed under that tag (or one omitted with it); and a file or unit test named after a
           listed file is listed under the same tag.
"""
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).parents[1]))
from c_source import feature_source
from features import FILES as TABLE, TAGS, closure, file_rows
from tables import read_table

GUARD = re.compile(r'\bUTS_OMIT_(\w+)')
DIRECTIVE = re.compile(r'\s*#\s*(ifndef|ifdef|if|elif|else|endif)\b(.*)')
OPENERS = ('if', 'ifdef', 'ifndef')
CONDITIONS = (*OPENERS, 'elif')
NOT_OMITTED = re.compile(r'!\s*defined\s*(?:\(\s*UTS_OMIT_(\w+)\s*\)|\s+UTS_OMIT_(\w+)\b)')
DECLARED = re.compile(r'^[A-Za-z_][\w \t\*]*?\b(\w+)\s*\([^;{]*\)\s*;', re.M)
DEFINED = re.compile(r'^[A-Za-z_][\w \t\*]*?\b(\w+)\s*\([^;{]*\)\s*\{', re.M)


def logical_lines(text):
    """(line number, text) with backslash continuations joined onto their first line."""
    lines = feature_source(text).split('\n')
    n = 0
    while n < len(lines):
        start, line = n + 1, lines[n]
        while line.endswith('\\') and n + 1 < len(lines):
            n += 1
            line = line[:-1] + ' ' + lines[n]
        yield start, line
        n += 1


def sources():
    return sorted(p for root in ('src', 'test') for p in Path(root).rglob('*.[ch]'))


def guard_lines(path):
    """(body, stub): lines where a UTS_OMIT_ condition sits among a function body's statements,
    and guards around table rows or .c file definitions that give an omitted build its own code."""
    found, stubs, stack, prev, conditions = [], [], [], '', []
    for n, line in logical_lines(path.read_text()):
        if line.lstrip().startswith('#'):
            match = DIRECTIVE.match(line)
            if not match:
                continue
            directive, expr = match.groups()
            guarded = GUARD.search(expr) if directive in CONDITIONS else None
            if guarded and stack and stack[-1] == 'body':
                found.append((n, guarded.group(1)))
            if directive in OPENERS:
                conditions.append(False)
            if not conditions:
                continue
            if directive == 'endif':
                conditions.pop()
                continue
            file_scope = path.suffix == '.c' and (not stack or stack[-1] == 'type')
            keep_only = file_scope or (stack and stack[-1] == 'init')
            feature_branch = bool(guarded and keep_only)
            omitted_branch = directive != 'ifndef' and GUARD.search(NOT_OMITTED.sub('', expr))
            if conditions[-1] or (feature_branch and omitted_branch):
                stubs.append(n)
            conditions[-1] |= feature_branch
            continue
        for ch in line:
            if ch == '{' and not stack:
                stack.append('body' if prev == ')' else 'init' if prev == '=' else 'type')
            elif ch == '{':
                stack.append('init' if stack[-1] == 'body' and prev == '=' else stack[-1])
            elif ch == '}' and stack:
                stack.pop()
            if not ch.isspace():
                prev = ch
    return found, stubs


def whole_file_guard(path):
    """The tag guarding all of a .c file's code, or None."""
    lines = [line.strip() for _, line in logical_lines(path.read_text())]
    lines = [line for line in lines if line and not re.match(r'#\s*(include|define _)', line)]
    opening = DIRECTIVE.match(lines[0]) if lines else None
    if not opening or opening.group(1) not in OPENERS:
        return None
    opening_tag = GUARD.search(opening.group(2))
    depth, branch_tag, body_tag = 1, None, None
    for i, line in enumerate(lines[1:], 1):
        match = DIRECTIVE.match(line)
        directive, expr = match.groups() if match else ('', '')
        if directive == 'endif':
            depth -= 1
            if depth == 0:
                tag = opening_tag or body_tag
                return tag.group(1).lower() if tag and i == len(lines) - 1 else None
        if not opening_tag:
            if depth == 1 and directive in ('elif', 'else'):
                branch_tag = GUARD.search(expr) if directive == 'elif' else None
            elif not branch_tag or (body_tag and branch_tag.group(1) != body_tag.group(1)):
                return None
            else:
                body_tag = branch_tag
        depth += directive in OPENERS
    return None


def update_kept_guards(stack, line):
    """Track tags whose absence is required in the current branch."""
    match = DIRECTIVE.match(line)
    if not match:
        return
    directive, expr = match.groups()
    tag = None
    if directive == 'ifndef' and (guard := GUARD.fullmatch(expr.strip())):
        tag = guard.group(1).lower()
    elif directive in ('if', 'elif') and (guard := NOT_OMITTED.fullmatch(expr.strip())):
        tag = (guard.group(1) or guard.group(2)).lower()
    if directive in OPENERS:
        stack.append(tag)
    elif directive in ('elif', 'else') and stack:
        stack[-1] = tag
    elif directive == 'endif' and stack:
        stack.pop()


def definition_is_guarded(before, tag):
    stack = []
    for _, line in logical_lines(before):
        update_kept_guards(stack, line)
    return tag in stack


def guarded_declarations():
    """{function: (tag, header)} for prototypes in a header's feature-present branch.
    clang-format indents body statements and a declaration's continuation lines, so a
    declaration starts on a column-0 line and runs to its ';' (prototype) or '{' (definition)."""
    out = {}
    for header in sorted(Path('src').rglob('*.h')):
        stack = []
        declaration = ""
        for _, raw in logical_lines(header.read_text()):
            line = raw.strip()
            if line.startswith("#"):
                declaration = ""
                update_kept_guards(stack, line)
                continue
            if not line:
                continue
            if raw[0].isspace():
                declaration = declaration and declaration + " " + line
            else:
                declaration = "" if line.startswith("}") else line
            if "{" in declaration:
                declaration = ""
            elif ";" in declaration:
                if any(stack):
                    for name in DECLARED.findall(declaration):
                        out.setdefault(name, (next(t for t in reversed(stack) if t), header))
                declaration = ""
    return out


def matches(pattern, path):
    return re.fullmatch(re.escape(pattern).replace('%', '.*'), str(path)) is not None


def listed_files(rows, files):
    """({file: single tags listing it}, problems for rows that match no file)."""
    listed, problems = {}, []
    for line, need, pattern in rows:
        hits = [f for f in files if matches(pattern, f)]
        if not hits:
            problems.append(f'table: {TABLE}:{line} {pattern} matches no file; fix or remove the row.')
        for f in hits:
            listed.setdefault(f, set()).update([need[0]] if len(need) == 1 else [])
    return listed, problems


def own_guards(listed):
    """Listed .c files guarding their own tag. A feature's header keeps its guard: it holds the
    stubs that callers outside the feature compile against."""
    problems = []
    for f, owners in sorted(listed.items()):
        if f.suffix != '.c':
            continue
        for tag in sorted({t for t in GUARD.findall(f.read_text()) if t.lower() in owners}):
            problems.append(f'table: {f} is listed under {tag.lower()} and guards UTS_OMIT_{tag}; '
                            'the build already leaves it out, so delete the guard.')
    return problems


def unlisted_definitions(listed, files, deps):
    """Files outside a tag that define what a header declares only with that tag, unless the
    definition sits under the same guard."""
    defined = {}
    for f in files:
        if f.suffix == '.c' and f.parts[0] == 'src':
            text = feature_source(f.read_text())
            for m in DEFINED.finditer(text):
                defined.setdefault(m.group(1), []).append((f, text[:m.start()]))
    problems = []
    for name, (tag, header) in sorted(guarded_declarations().items()):
        with_tag = set(closure([tag], deps))
        for f, before in defined.get(name, []):
            if listed.get(f, set()) & with_tag or definition_is_guarded(before, tag):
                continue
            problems.append(f'table: {f} defines {name}, which {header} declares under '
                            f'UTS_OMIT_{tag.upper()}; list {f} under {tag} in {TABLE}.')
    return problems


def unlisted_names(listed, files):
    """Sources and unit tests named after a listed source file (its stem, or stem_*)."""
    stems = {(f.parts[1], f.stem): owners for f, owners in listed.items()
             if f.suffix == '.c' and owners and f.parts[0] == 'src'}
    problems = []
    for f in files:
        test = f.parts[0] == 'test'
        if f.suffix != '.c' or f in listed or (test and not f.stem.startswith('unit_')):
            continue
        stem = f.stem[len('unit_'):] if test else f.stem
        for (module, owner), owners in stems.items():
            if f.parts[1] == module and (stem == owner or stem.startswith(owner + '_')):
                problems.append(f'table: {f} is named after {module}/{owner}.c, listed under '
                                f'{", ".join(sorted(owners))}; list it there too in {TABLE}.')
                break
    return problems


def table_problems(files):
    listed, problems = listed_files(file_rows(), files)
    deps = read_table(TAGS)
    return (problems + own_guards(listed) + unlisted_definitions(listed, files, deps) +
            unlisted_names(listed, files))


def main():
    files = sources() + sorted(Path('third_party').rglob('*.c'))
    problems = []
    for path in sources():
        body, stubs = guard_lines(path)
        for n, tag in body:
            problems.append(f'body: {path}:{n} tests UTS_OMIT_{tag} inside a function body. Call '
                            f'the feature through its header, whose UTS_OMIT_{tag} branch holds '
                            f'the stubs, or test UTS_HAS_{tag} (base/feature.h) for this '
                            "module's own output.")
        for n in stubs:
            problems.append(f'stub: {path}:{n} gives the omitted build its own code. Use '
                            '#ifndef UTS_OMIT_<TAG> without #else to keep out a row or definition. '
                            "Put the stub in the feature's header, or select the value with "
                            'UTS_HAS_<TAG> (base/feature.h).')
        if path.suffix == '.c' and (tag := whole_file_guard(path)):
            problems.append(f'whole-file: {path} sits inside one UTS_OMIT_{tag.upper()} guard; '
                            f'delete the guard and list the file under {tag} in {TABLE}.')
    problems += table_problems(files)
    if problems:
        sys.exit('\n'.join(problems))
    print(f'feature layout: no guard in a function body, no stub in a .c file or table, no whole-file '
          f'guard, {TABLE} complete')


if __name__ == '__main__':
    main()
