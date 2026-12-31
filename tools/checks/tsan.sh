#!/bin/sh
# Run instrumented tests and scenarios in series and fail on reports from any subprocess.
set -eu
profile=$1
bin=$(realpath "$2")
shift 2
out=$(mktemp -d "$(pwd)/build/tsan-$profile.XXXXXX")
chmod 755 "$out"
echo "ThreadSanitizer artifacts: $out"
export OURS_BIN="$bin/subscaled" UTS_SCENARIO_TSAN=1

check_reports() {
    for report in "$reports"/tsan.*; do
        [ -f "$report" ] || continue
        cat "$report" >&2
        result=1
    done
    # The supervised Taildrive launch clears TSAN_OPTIONS. Its diagnostics go
    # to the parent daemon's stderr, which the harness records here.
    for log; do
        [ -f "$log" ] || continue
        if grep -nE '^(WARNING|FATAL|SUMMARY): ThreadSanitizer:' "$log" >&2; then
            echo "Full report in $log" >&2
            result=1
        fi
    done
    return "$result"
}

report_to() {
    reports=$1
    mkdir -m 1777 "$reports"
    # The drive CLI runs as the share owner. Give every user a place to write a
    # report even if the scenario does not see that process fail.
    export TSAN_OPTIONS="halt_on_error=1:atexit_sleep_ms=0:log_path=$reports/tsan"
}

report_to "$out/units"
for unit; do
    echo "ThreadSanitizer $profile $unit"
    result=0
    "$bin/$unit" || result=$?
    check_reports
done

scenarios='tun-bulk tun-bulk-path peers-1k pipeline-churn'
if [ "$profile" = full ]; then
    scenarios="$scenarios drive taildrive-child"
fi

export TUN_BULK_EXTRA_PEERS=300 TUN_BULK_ACTIVE_PEERS=255
export UTS_LEVEL
for UTS_LEVEL in balanced max; do
    mkdir "$out/$UTS_LEVEL"
    for scenario in $scenarios; do
        echo "ThreadSanitizer $profile $UTS_LEVEL workers=$UTS_CRYPTO_WORKERS $scenario"
        report_to "$out/$UTS_LEVEL/$scenario-reports"
        impls=ours,ours
        if [ "$scenario" = taildrive-child ]; then impls=ours; fi
        result=0
        scenario_out="$out/$UTS_LEVEL/$scenario"
        build/tsharness run -scenario "$scenario" -impls "$impls" -out "$scenario_out" || result=$?
        check_reports "$scenario_out"/node*.log
    done
done
