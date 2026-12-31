#!/bin/sh
# Prove pre-authentication parsers memory-safe with CBMC: run the named proofs from
# tools/cbmc/<name>.c, or every proof with no names, two at a time. See tools/cbmc/README.md.
set -eu
version=6.11.0
sha256=b3721aa541038384d7801ea3aeabbcddc3e8845ac8f1cbff637cf8dec7481ac8
bin=.cache/cbmc-$version
out=build/cbmc
# CBMC's memory grows steeply with a proof's bound, and the machine is shared: never more than
# two proofs at once, each killed past 6 GiB of address space or its timeout.
jobs=2
memory=6442450944

# The pinned release's tools, extracted from its Debian package once.
tools='goto-cc goto-instrument cbmc'
fetch() {
    [ ! -x "$bin/cbmc" ] || return 0
    mkdir -p "$bin"
    deb=$bin/cbmc.deb
    curl -fsSL --retry 3 -o "$deb" \
        "https://github.com/diffblue/cbmc/releases/download/cbmc-$version/ubuntu-24.04-cbmc-$version-Linux.deb"
    echo "$sha256  $deb" | sha256sum -c - >/dev/null
    for tool in $tools; do
        ar p "$deb" data.tar.gz | tar -xzO "./usr/bin/$tool" >"$bin/$tool.part"
        chmod +x "$bin/$tool.part"
        mv "$bin/$tool.part" "$bin/$tool"
    done
    rm "$deb"
}

# What every proof checks. Unwinding assertions turn a loop bound that is too small into a
# failure, never a partial proof.
checks='--bounds-check --pointer-check --pointer-primitive-check --pointer-overflow-check
    --signed-overflow-check --undefined-shift-check --div-by-zero-check --unwinding-assertions'

# A proof's header comment names its sources ("cbmc-sources:"), its loop bounds ("cbmc-flags:")
# and optionally functions to replace with proven stubs ("cbmc-replace: f:stub ...").
field() {
    sed -n "s/^ \* cbmc-$1: //p" "$2"
}
prove() {
    name=$1
    proof=tools/cbmc/$name.c
    if [ ! -f "$proof" ]; then
        echo "No proof $proof; name one of tools/cbmc/*.c." >&2
        return 1
    fi
    log=$out/$name.log
    goto=$out/$name.goto
    start=$(date +%s)
    replace=
    for call in $(field replace "$proof"); do
        replace="$replace --replace-calls $call"
    done
    # shellcheck disable=SC2046,SC2086 # sources, flags and checks are word lists
    if "$bin/goto-cc" -std=c11 -Isrc -D_GNU_SOURCE --function harness -o "$goto" \
        "$proof" $(field sources "$proof") >"$log" 2>&1 &&
        { [ -z "$replace" ] || "$bin/goto-instrument" $replace "$goto" "$goto" >>"$log" 2>&1; } &&
        measured timeout "${CBMC_TIMEOUT:-900}" prlimit --as=$memory \
            "$bin/cbmc" $checks $(field flags "$proof") "$goto" >>"$log" 2>&1; then
        rm "$goto"
        printf 'PASS cbmc %s (%ss, %s MiB)\n' "$name" $(($(date +%s) - start)) "$(peak "$log")"
        return 0
    fi
    took="$(($(date +%s) - start))s, $(peak "$log") MiB"
    if ! grep -q '^VERIFICATION FAILED$' "$log"; then
        grep -E 'error|out of memory' "$log" >&2 || :
        printf 'FAIL cbmc %s (%s): no verdict within %ss and %s bytes. Lower the bound in %s.\n' \
            "$name" "$took" "${CBMC_TIMEOUT:-900}" $memory "$proof" >&2
        return 1
    fi
    grep -E 'FAILURE$' "$log" >&2 || :
    printf 'FAIL cbmc %s (%s): fix the parser, not the proof. Trace the failure with\n' \
        "$name" "$took" >&2
    printf '  tools/dev %s --stop-on-fail --trace %s %s\n' "$bin/cbmc" "$(field flags "$proof")" \
        "$goto" >&2
    return 1
}

# Run a command and append its peak resident memory to the log it writes.
measured() {
    python3 -I -c 'import resource, subprocess, sys
status = subprocess.run(sys.argv[1:]).returncode
print("peak-rss-kib", resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)
sys.exit(status)' "$@"
}
peak() {
    sed -n 's/^peak-rss-kib \([0-9]*\)$/\1/p' "$1" | awk '{print int($1 / 1024)}'
}

fetch
[ "${1:-}" != --fetch ] || exit 0
mkdir -p "$out"
if [ $# -eq 0 ]; then
    # shellcheck disable=SC2046 # one name per proof file
    set -- $(basename -s .c tools/cbmc/*.c)
fi
if [ $# -eq 1 ]; then
    prove "$1"
else
    printf '%s\n' "$@" | xargs -P $jobs -n 1 sh "$0"
fi
