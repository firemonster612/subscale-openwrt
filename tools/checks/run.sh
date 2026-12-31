#!/bin/sh
# Report every gate consistently while retaining detailed failure logs.
set -eu
name=$1
shift
mkdir -p build/check-logs
log=build/check-logs/$name.log
start=$(date +%s)
result=0
if [ "$1" = --skip ]; then
    printf '%s\n' "$2" >"$log"
    result=77
else
    "$@" >"$log" 2>&1 || result=$?
fi
elapsed=$(($(date +%s) - start))
printf '%s\n' "$elapsed" >"$log.seconds"
case "$result" in
0)
    printf 'PASS\n' >"$log.status"
    printf 'PASS %s (%ss)\n' "$name" "$elapsed"
    ;;
77)
    printf 'SKIP\n' >"$log.status"
    reason=$(grep '^SKIP ' "$log") || reason=$(cat "$log")
    printf 'SKIP %s (%s)\n' "$name" "$reason"
    if [ "${CHECK_REQUIRE_NO_SKIPS:-0}" = 1 ]; then
        printf 'Resolve the skip reason or unset CHECK_REQUIRE_NO_SKIPS.\n' >&2
        exit 1
    fi
    ;;
*)
    printf 'FAIL\n' >"$log.status"
    cat "$log" >&2
    printf 'FAIL %s (%ss; see %s)\n' "$name" "$elapsed" "$log" >&2
    exit 1
    ;;
esac
