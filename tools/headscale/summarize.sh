#!/bin/sh
set -eu

tool_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
tests=$("$tool_dir/run.sh" --list)

status=0
report=$(awk -v tests="$tests" '
    BEGIN {
        total = split(tests, names, "\n")
        for (i = 1; i <= total; i++) selected[names[i]] = 1
    }
    FILENAME == ARGV[1] { expected[$1] = 1; next }
    NF != 3 || $1 !~ /^(PASS|FAIL|FLAKY|SKIP)$/ || $3 !~ /^[0-9]+$/ {
        print "Invalid result: " $0
        failed = 1
        next
    }
    {
        result = $1
        test = $2
        count[result]++
        if (result == "FAIL" && !(test in expected)) {
            print "Unexpected failure: " test
            failed = 1
        }
        if (!(test in selected) || seen[test]++) {
            print "Unexpected or duplicate result: " test
            failed = 1
        }
        if (result == "FLAKY") print "Flaky: " test
        if ((result == "PASS" || result == "FLAKY") && (test in expected))
            print "Expected failure passed: " test
    }
    END {
        for (i = 1; i <= total; i++) {
            if (names[i] in seen) continue
            print "Missing result: " names[i]
            failed = 1
        }
        printf "PASS %d, FAIL %d, FLAKY %d, SKIP %d\n", count["PASS"], count["FAIL"], count["FLAKY"], count["SKIP"]
        exit failed
    }
' "$tool_dir/expected-failures.txt" "$@") || status=$?
printf '%s\n' "$report"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    printf '## Headscale integration\n\n~~~text\n%s\n~~~\n' "$report" >>"$GITHUB_STEP_SUMMARY"
fi
exit "$status"
