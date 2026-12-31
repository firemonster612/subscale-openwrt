#!/bin/sh
# Model-check each named configuration in docs/formal with TLC (docs/formal/README.md).
# A configuration Module_name.cfg checks Module.tla. The heap, direct memory and worker caps are
# fixed so a run stays within its share of a shared machine; TLC keeps fingerprints and the
# state queue on disk under build/tla.
# Usage: tools/tla.sh PipeTx_drain PipeRx_forget ...
set -eu
jar=/opt/tla/tla2tools.jar
[ -f "$jar" ] || {
    echo "TLC is missing at $jar. Run make tla through tools/dev, whose image pins it." >&2
    exit 1
}
mkdir -p build/tla "${TMPDIR:-/work/.cache/tmp}"
status=0
for name in "$@"; do
    module=${name%%_*}
    log=build/tla/$name.log
    printf 'TLC %s ... ' "$name"
    if java -Xmx6g -XX:MaxDirectMemorySize=512m -XX:+UseParallelGC \
        -Djava.io.tmpdir="${TMPDIR:-/work/.cache/tmp}" -cp "$jar" tlc2.TLC \
        -workers 4 -cleanup -metadir "build/tla/$name.states" \
        -config "docs/formal/$name.cfg" "docs/formal/$module.tla" >"$log" 2>&1; then
        states=$(grep -h 'distinct states found, 0 states left' "$log" | tail -n 1)
        printf 'PASS: %s %s\n' "${states#*: }" "$(grep -h '^Finished in' "$log")"
    else
        echo FAIL
        grep -h -A3 -e '^Error' -e 'is violated' "$log" | head -20 >&2
        echo "The trace is in $log. Fix the C code or the model, as docs/formal/README.md says." >&2
        status=1
    fi
done
exit "$status"
