#!/bin/sh
# Regenerate the NFC tables from the harness's pinned golang.org/x/text and compare them.
set -eu
generated=$(python3 -I tools/utf8-nfc.py | clang-format --assume-filename=src/base/utf8_nfc_tables.h)
printf '%s\n' "$generated" | diff -u src/base/utf8_nfc_tables.h - || {
    echo 'src/base/utf8_nfc_tables.h is stale. Regenerate it as tools/utf8-nfc.py says.' >&2
    exit 1
}
