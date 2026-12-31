#!/bin/sh
# Compile each source header with no preceding project declarations.
set -eu
mkdir -p build/headers
find src -name '*.h' -type f | sort >build/headers/list
while IFS= read -r header; do
    printf '#include "%s"\n' "${header#src/}" >build/headers/alone.c
    if ! /opt/musl-x86_64/bin/musl-gcc -std=c11 -Wall -Wextra -Werror -Isrc -Isrc/netstack -Ithird_party/lwip/src/include -fsyntax-only build/headers/alone.c; then
        echo "$header: include the declarations this header uses directly; make it compile alone." >&2
        exit 1
    fi
done <build/headers/list
# Each header's guard is named for its stem: SUBSCALE_<STEM>_H under src/ and
# SUBSCALE_TEST_<STEM>_H under test/. The generated root store has none.
find src test -name '*.h' -type f ! -path src/crypto/x509_roots.h -exec awk '
    FNR == 1 {
        stem = FILENAME
        sub(/.*\//, "", stem)
        sub(/\.h$/, "", stem)
        want[FILENAME] = (FILENAME ~ /^test\// ? "SUBSCALE_TEST_" : "SUBSCALE_") toupper(stem) "_H"
    }
    /^#ifndef / && !(FILENAME in guard) { guard[FILENAME] = $2 }
    END {
        for (f in want)
            if (guard[f] != want[f]) {
                print f ": open it with the include guard #ifndef " want[f] "." >"/dev/stderr"
                bad = 1
            }
        exit bad
    }' {} +
# Two headers with one stem in src/ or in test/ get one guard: whichever comes second compiles
# to nothing.
find src test -name '*.h' -type f -exec grep -H -m1 '^#ifndef [A-Z0-9_]*_H$' {} + |
    awk -F':#ifndef ' '{ files[$2] = files[$2] " " $1; n[$2]++ }
        END {
            for (g in n)
                if (n[g] > 1) {
                    print g ":" files[g] ": rename one header; two headers with one stem share a guard." >"/dev/stderr"
                    bad = 1
                }
            exit bad
        }'
