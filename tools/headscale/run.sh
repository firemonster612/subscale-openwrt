#!/bin/sh
set -eu
export LC_ALL=C

tool_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
export HEADSCALE_DIR="${HEADSCALE_DIR:-$tool_dir/../../.cache/headscale}"

die() {
    printf '%s\n' "$*" >&2
    exit 1
}

list_tests() {
    tests=${TESTS:-}
    if [ -z "$tests" ]; then
        tests=$(sed -nE 's/^func (Test[[:alnum:]_]+)\(t \*testing\.T\).*/\1/p' \
            "$HEADSCALE_DIR"/integration/*_test.go)
    fi

    tests=$(printf '%s\n' "$tests" | awk '
        FILENAME == ARGV[1] { skip[$1] = 1; next }
        {
            for (i = 1; i <= NF; i++) {
                if ($i !~ /^Test[[:alnum:]_]+$/) { print "Invalid test name " $i; bad = 1 }
                else if (!($i in skip)) print $i
            }
        }
        END { exit bad }
    ' "$tool_dir/skip.txt" -) || die "$tests"
    [ -n "$tests" ] || die 'No eligible Headscale tests found'
    printf '%s\n' "$tests" | sort -u
}

run_attempt() {
    test_name=$1
    log=$2
    # hi returns nonzero on test failure. Use the exact top-level result in its log.
    (cd "$HEADSCALE_DIR" && ./hi run "^$test_name\$" --failfast=false --timeout=40m \
        --clean-before=false --clean-after=true) >"$log" 2>&1 || :
    awk -v test="$test_name" '
        /^--- / && $3 == test {
            if ($2 == "FAIL:") { result = "FAIL"; exit }
            if ($2 == "PASS:") result = "PASS"
            if ($2 == "SKIP:") result = "SKIP"
        }
        END { print (result ? result : "FAIL") }
    ' "$log"
}

run_test() {
    outdir=$1
    test_name=$2
    log="$outdir/logs/$test_name.log"
    retry_log="$outdir/logs/$test_name.retry.log"
    started=$(date +%s)
    result=$(run_attempt "$test_name" "$log")
    if [ "$result" = FAIL ]; then
        if [ "$(run_attempt "$test_name" "$retry_log")" = PASS ]; then
            result=FLAKY
        fi
    else
        rm "$log"
        if [ -f "$retry_log" ]; then rm "$retry_log"; fi
    fi
    seconds=$(($(date +%s) - started))
    printf '%s %s %s\n' "$result" "$test_name" "$seconds" | tee -a "$outdir/results.txt"
}

case ${1:-} in
--list)
    list_tests
    exit
    ;;
--run-test)
    run_test "$2" "$3"
    exit
    ;;
esac

[ "$#" -eq 3 ] || die "Usage: $0 <shard> <shards> <outdir>"
shard=$1
shards=$2
outdir=$3
parallel=${PARALLEL:-2}
for number in "$shard" "$shards" "$parallel"; do
    case $number in '' | *[!0-9]*) die "Expected a nonnegative integer, got '$number'" ;; esac
done
[ "$shard" -lt "$shards" ] || die 'Shard index must be smaller than the shard count'
[ "$parallel" -gt 0 ] || die 'PARALLEL must be greater than zero'
[ -x "$HEADSCALE_DIR/hi" ] || die "Build hi in $HEADSCALE_DIR first"

export HEADSCALE_INTEGRATION_HEADSCALE_IMAGE=headscale-it:local
export HEADSCALE_INTEGRATION_TAILSCALE_IMAGE="${SUBSCALE_IMAGE:?Set SUBSCALE_IMAGE}"
export HEADSCALE_INTEGRATION_SUBSCALE_ALL=1

mkdir -p "$outdir/logs"
: >"$outdir/results.txt"
tests=$(list_tests)
selected=$(printf '%s\n' "$tests" | awk -v shard="$shard" -v shards="$shards" \
    '(NR - 1) % shards == shard')
[ -n "$selected" ] || exit 0
printf '%s\n' "$selected" | xargs -P "$parallel" -n 1 "$tool_dir/run.sh" --run-test "$outdir"
