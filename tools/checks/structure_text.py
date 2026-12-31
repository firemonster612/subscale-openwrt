"""Rules that send hand-written character classes, hex alphabets and truth types in product
code to the shared definition that owns each."""
import re

ASCII_RANGE = re.compile(r"'[aA0]'[ \t]*&&[ \t]*[^&|\n]+<=[ \t]*'[zZ9]'")
# A test for a space or a tab, in either order, within one expression.
SPACE_TAB = re.compile(r"==[ \t]*' '[^;{}]*?\|\|[^;{}]*?==[ \t]*'\\t'"
                       r"|==[ \t]*'\\t'[^;{}]*?\|\|[^;{}]*?==[ \t]*' '")
HEX_ALPHABET = re.compile(r'"0123456789(?:abcdef|ABCDEF)"')
TRUTH_TYPE = re.compile(r"\b(?:bool|_Bool)\b|<stdbool\.h>")


def check_ascii(path, clean, layers, add):
    if path.as_posix() == "src/base/ascii.h" or path.as_posix().startswith("src/crypto/crypto_"):
        return
    owner = path.parts[1]
    if owner != "base" and not {"*", "base", "base/ascii.h"}.intersection(layers.get(owner, [])):
        return
    count = len(ASCII_RANGE.findall(clean))
    if count:
        add("ascii-class", path.as_posix(), count, "Use the ascii_* class tests in base/ascii.h.")
    count = len(SPACE_TAB.findall(clean))
    if count:
        add("space-chain", path.as_posix(), count,
            "Use ascii_is_blank, ascii_is_json_space or ascii_is_space from base/ascii.h.")


def check_hex_alphabet(path, clean, add):
    if path.as_posix() == "src/base/hex.c":
        return
    count = len(HEX_ALPHABET.findall(clean))
    if count:
        add("hex-alphabet", path.as_posix(), count, "Use hex_lower or hex_upper from base/hex.h.")


def check_public_truth(path, code, public_headers, add):
    if path.name not in public_headers.get(path.parts[1], []):
        return
    count = len(TRUTH_TYPE.findall(code))
    if count:
        add("public-bool", path.as_posix(), count,
            "Public headers take and return int for truth values; keep bool and stdbool.h in .c files.")


def check_text_owners(path, clean, code, layers, public_headers, add):
    """The rules above, for one product source file."""
    check_ascii(path, clean, layers, add)
    check_hex_alphabet(path, clean, add)
    check_public_truth(path, code, public_headers, add)
