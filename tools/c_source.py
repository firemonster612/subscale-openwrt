"""Mask source comments and literals while preserving locations."""
import re


QUOTED = r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')"""
# Preserve offsets and line breaks so diagnostics can point back to the source.
BLOCK_COMMENT = r"/\*.*?\*/"
C_CONTINUED_TOKENS = re.compile(BLOCK_COMMENT + r"|//(?:\\\n|[^\n])*|" + QUOTED, re.S)
GO_TOKENS = re.compile(BLOCK_COMMENT + r"|//[^\n]*|`[^`]*`|" + QUOTED, re.S)
LINE_COMMENT = r"//[^\n]*"
C_TOKENS = re.compile(BLOCK_COMMENT + "|" + LINE_COMMENT + "|" + QUOTED, re.S)
ASSIGN = r"\s*(?:=(?!=)|(?:<<|>>|[-+*/%&^|])=|\+\+|--)"
STRUCT_DECL = re.compile(r"\bstruct\s+(?P<tag>\w+)\b\s*(?:(?:const|volatile)\s+)*"
                         r"\*?\s*(?:(?:const|volatile)\s+)*(?P<name>[A-Za-z_]\w*)")


def blank(token):
    return re.sub(r"[^\n]", " ", token[0])


def blank_comments(text):
    return C_TOKENS.sub(lambda match: blank(match) if match[0].startswith("/") else match[0], text)


def blank_code(text):
    return C_TOKENS.sub(blank, text)


def feature_source(text):
    # Feature layout treats comments before quoting and strips line comments. This
    # preserves the line-end backslashes it uses to join preprocessor directives.
    text = re.sub(BLOCK_COMMENT, blank, text, flags=re.S)
    text = re.sub(LINE_COMMENT, "", text)
    return re.sub(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'', '""', text)


def source_views(text, tokens):
    clean, code, starts, ends = [], [], [], []
    end = 0
    for token in tokens.finditer(text):
        chunk = text[end:token.start()]
        clean.append(chunk)
        code.append(chunk)
        end = token.end()
        masked = blank(token)
        code.append(masked)
        if token[0].startswith(("//", "/*")):
            clean.append(masked)
        else:
            starts.append(token.start())
            ends.append(end)
            clean.append(token[0])
    return "".join(clean) + text[end:], "".join(code) + text[end:], starts, ends


def typed_names(code, types):
    return {match["name"] for match in STRUCT_DECL.finditer(code) if match["tag"] in types}


def member_writes(code, names, member=r"\w+", start=0, end=None, *, expression_receivers=False):
    index = r"\s*\[[^\];]*\]"
    receivers = [rf"\b(?:{'|'.join(sorted(names))})(?:{index})*"] if names else []
    if expression_receivers:
        postfix_end = r"[)\]}]"
        receivers.extend((postfix_end, rf"(?:\w|{postfix_end})\s*(?:->|\.)\s*\w+"))
    if not receivers:
        return
    member_path = rf"(?:{index}|\s*(?:->|\.)\s*\w+)*"
    field = rf"(?:{'|'.join(receivers)})\s*(?:->|\.)\s*(?:{member})\b{member_path}"
    write = re.compile(r"(?:\+\+|--)\s*" + field + "|" + field + ASSIGN)
    yield from write.finditer(code, start, len(code) if end is None else end)
