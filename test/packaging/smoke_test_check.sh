#!/bin/sh
# Exercise the router smoke test with a fake filesystem and fake router tools.
set -eu

smoke_script=packaging/openwrt/smoke-test.sh
if ! sed -nE "s/^[[:space:]]*trap '([^']+)' .*/\1/p" "$smoke_script" |
    awk -F ';[[:space:]]*' '{
        for (i = 1; i <= NF; i++)
            if ($i !~ / >&3( 2>&3)?$/ || ($i ~ /^restore / && $i !~ / 2>&3$/))
                exit 1
    } END { if (!NR) exit 1 }'; then
    echo "FAIL smoke trap output. Redirect each trap command to saved fd 3 and restore stderr with 2>&3." >&2
    exit 1
fi

scratch=$(mktemp -d "${TMPDIR:?}/smoke.XXXXXX")
trap 'find "$scratch" -depth -delete' EXIT
SMOKE_TEST_ROOT=$scratch/router
export SMOKE_TEST_ROOT scratch
bin=$scratch/bin
jq_bin=$scratch/jq-bin
mkdir -p "$bin" "$jq_bin" "$SMOKE_TEST_ROOT/etc/init.d" "$SMOKE_TEST_ROOT/usr/sbin" \
    "$SMOKE_TEST_ROOT/lib" "$SMOKE_TEST_ROOT/var/run/tailscale"

for tool in awk cat env grep head id mktemp rm; do
    ln -s "$(command -v "$tool")" "$bin/$tool"
done

cat >"$scratch/router-tool" <<'EOF'
#!/bin/sh
set -eu
tool=${0##*/}
printf '%s %s\n' "$tool" "$*" >>"$scratch/calls"
# block-at holds "N PATTERN": the Nth call matching the glob waits for the checker to kill the test.
if [ -s "$scratch/block-at" ]; then
    read -r nth pattern <"$scratch/block-at"
    case "$tool $*" in
    $pattern)
        if [ "$nth" -gt 1 ]; then
            echo "$((nth - 1)) $pattern" >"$scratch/block-at"
        else
            : >"$scratch/block-at"
            : >"$scratch/blocked"
            ticks=0
            until [ -f "$scratch/resume" ]; do
                [ "$ticks" -lt 300 ] || exit 2
                ticks=$((ticks + 1))
                /bin/sleep .02
            done
        fi
        ;;
    esac
fi
case $tool in
opkg)
    [ "$2" = "$package_name" ] || exit 0
    echo "$package_name - $package_version"
    ;;
uci) echo nftables ;;
pidof)
    if [ -s "$scratch/stop-polls" ]; then
        polls=$(($(cat "$scratch/stop-polls") - 1))
        if [ "$polls" -eq 0 ]; then
            cat "$scratch/pid"
            : >"$scratch/pid"
            : >"$scratch/stop-polls"
            exit 0
        else
            echo "$polls" >"$scratch/stop-polls"
        fi
    fi
    [ -s "$scratch/pid" ] && cat "$scratch/pid"
    ;;
pgrep) exit 1 ;;
sleep) : ;;
ld-musl-aarch64.so.1)
    [ "$*" = "--list $SMOKE_TEST_ROOT/usr/sbin/tailscaled" ]
    ;;
tailscaled)
    case $1 in
    --version) echo 1.104.7 ;;
    --cleanup) [ ! -s "$scratch/pid" ] ;;
    *) exit 2 ;;
    esac
    ;;
tailscale)
    if [ "$0" = "$SMOKE_TEST_ROOT/etc/init.d/tailscale" ]; then
        case $1 in
        enabled) exit 0 ;;
        stop)
            case $scenario in
            slow-stop) echo 12 >"$scratch/stop-polls"; exit 0 ;;
            stop-never-completes) exit 0 ;;
            esac
            [ "$scenario" != stop-fails ] || exit 1
            if [ "$scenario" = final-stop-fails ] && [ "$(cat "$scratch/pid")" = 411 ]; then
                exit 1
            fi
            : >"$scratch/pid"
            ;;
        start)
            case $scenario in
            start-fails) echo 410 >"$scratch/pid" ;;
            *)
                new_pid=$(cat "$scratch/next-pid")
                echo "$new_pid" >"$scratch/pid"
                echo "$((new_pid + 1))" >"$scratch/next-pid"
                ;;
            esac
            ;;
        *) exit 2 ;;
        esac
        exit 0
    fi
    case $1 in
    version) echo 1.104.7 ;;
    status)
        [ -s "$scratch/pid" ] || exit 1
        printf '{"BackendState":"%s","TUN":true,"AuthURL":""}\n' "$(cat "$scratch/state")"
        ;;
    up)
        [ "$2" = --auth-key ]
        case $3 in file:*) [ "$(cat "${3#file:}")" = test-auth-key ] ;; *) exit 2 ;; esac
        echo Running >"$scratch/state"
        ;;
    logout) echo NeedsLogin >"$scratch/state" ;;
    *) exit 2 ;;
    esac
    ;;
ip)
    running=false
    [ -s "$scratch/pid" ] && [ "$(cat "$scratch/state")" = Running ] && running=true
    case $* in
    'link show tailscale0') [ -s "$scratch/pid" ] ;;
    '-o link show')
        echo '1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN'
        [ ! -s "$scratch/pid" ] || echo '5: tailscale0: <POINTOPOINT,UP,LOWER_UP> mtu 1280 state UNKNOWN'
        ;;
    'route show table all')
        echo 'default via 192.0.2.1 dev eth0'
        if [ "$scenario" = named-table-route ]; then
            echo 'blackhole 192.0.2.0/24 table subscale_table'
        elif $running; then
            echo '100.100.100.100 dev tailscale0 table 52'
        fi
        ;;
    'rule show')
        echo '32766:	from all lookup main'
        ! $running || echo '5270:	from all lookup 52'
        ;;
    *) exit 2 ;;
    esac
    ;;
nft)
    if [ "$scenario" = nft-fails ]; then
        echo 'Error: Could not process rule: Operation not permitted' >&2
        exit 1
    fi
    running=false
    [ -s "$scratch/pid" ] && [ "$(cat "$scratch/state")" = Running ] && running=true
    case $* in
    'list chains ip')
        printf 'table ip filter {\n\tchain INPUT {\n\t}\n'
        ! $running || printf '\tchain ts-input {\n\t}\n\tchain ts-forward {\n\t}\n'
        printf '}\ntable ip nat {\n'
        ! $running || printf '\tchain ts-postrouting {\n\t}\n'
        printf '}\n'
        ;;
    '-a -n list chain ip filter ts-input') $running && echo 'ip saddr 100.64.0.0/10 drop' ;;
    *) exit 2 ;;
    esac
    ;;
*) exit 2 ;;
esac
EOF

cat >"$jq_bin/jq" <<'EOF'
#!/usr/bin/python3
import json
import sys

_, mode, query = sys.argv
data = json.load(sys.stdin)
state = data.get("BackendState")
if mode == "-r" and query == ".BackendState":
    print(state or "null")
elif mode == "-e" and query.startswith("type =="):
    sys.exit(0 if data.get("TUN") is True and isinstance(state, str) and "AuthURL" in data else 1)
else:
    sys.exit(2)
EOF

chmod +x "$scratch/router-tool" "$jq_bin/jq"
for tool in opkg uci pidof pgrep sleep tailscale ip nft; do
    ln -s "$scratch/router-tool" "$bin/$tool"
done
for tool in etc/init.d/tailscale usr/sbin/tailscaled lib/ld-musl-aarch64.so.1; do
    ln -s "$scratch/router-tool" "$SMOKE_TEST_ROOT/$tool"
done
python3 - "$SMOKE_TEST_ROOT/var/run/tailscale/tailscaled.sock" <<'EOF'
import socket
import sys

with socket.socket(socket.AF_UNIX) as server:
    server.bind(sys.argv[1])
EOF

fixture() {
    scenario=$1
    package_name=tailscale
    package_version=1.104.7+u1-r1
    tool_path=$bin:$jq_bin
    : >"$scratch/calls"
    : >"$scratch/stop-polls"
    : >"$scratch/block-at"
    for marker in blocked resume; do
        [ ! -f "$scratch/$marker" ] || rm "$scratch/$marker"
    done
    echo 410 >"$scratch/pid"
    echo 411 >"$scratch/next-pid"
    echo NeedsLogin >"$scratch/state"
}

run_smoke() {
    export package_name package_version scenario
    TMPDIR=$scratch PATH=$tool_path exec /bin/sh "$smoke_script" "$@" >"$scratch/output" 2>&1
}
smoke() (run_smoke "$@")

# killed_at N PATTERN [ARG...]: run the smoke test, kill it with TERM during the Nth call matching
# PATTERN, and fail unless the killed test exits non-zero.
killed_at() {
    echo "$1 $2" >"$scratch/block-at"
    shift 2
    run_smoke "$@" &
    smoke_pid=$!
    ticks=0
    until [ -f "$scratch/blocked" ]; do
        [ "$ticks" -lt 300 ] || die "never reached the blocked call"
        ticks=$((ticks + 1))
        sleep .02
    done
    kill -TERM "$smoke_pid"
    : >"$scratch/resume"
    if wait "$smoke_pid"; then die "interrupted test passed"; fi
}

die() {
    printf 'FAIL %s. %s\n' "$scenario" "$*" >&2
    cat "$scratch/output" "$scratch/calls" >&2
    exit 1
}

output_line() {
    grep -qxF "$1" "$scratch/output" || die "missing output: $1"
}

mutations() {
    grep -E '^(tailscale (stop|start|up|logout|enable|disable)|tailscaled --cleanup)( |$)' "$scratch/calls"
}

expect_mutations() {
    actual=$(mutations) || actual=
    [ "$actual" = "$1" ] || die "unexpected service or login changes"
}

expect_pid() {
    [ "$(cat "$scratch/pid")" = "$1" ] || die "unexpected final tailscaled PID"
}

passed() {
    output_line '0 check(s) failed'
    if grep -q '^FAIL ' "$scratch/output"; then
        die "a check failed"
    fi
}

fixture stock-package
package_version=1.102.3-r1
if smoke; then die "stock package passed"; fi
expect_mutations ''
output_line 'FAIL installed package is not Subscale: tailscale - 1.102.3-r1'
output_line 'Nothing was changed.'
echo 'PASS stock package installed'

fixture standalone-package
package_name=subscale
package_version=1.104.7_p1-r1
smoke --preflight-only || die "standalone package failed preflight"
expect_mutations ''
output_line 'PASS installed package: subscale - 1.104.7_p1-r1'

fixture missing-jq
tool_path=$bin
if smoke; then die "preflight passed without jq"; fi
expect_mutations ''
output_line 'FAIL jq is available'
output_line 'Nothing was changed.'
echo 'PASS missing jq'

fixture nft-fails
if smoke; then die "a failed nft inspection passed"; fi
expect_mutations ''
output_line 'FAIL inspection failed: nft list chains ip'
output_line 'Nothing was changed.'
echo 'PASS failed inspection stops the test'

mkdir "$scratch/bad-parser"
cat >"$scratch/bad-parser/awk" <<'EOF'
#!/bin/sh
[ "$(cat "$scratch/next-pid")" = 411 ] || exit 2
exec "$scratch/bin/awk" "$@"
EOF
chmod +x "$scratch/bad-parser/awk"

fixture parser-fails-in-preflight
tool_path=$scratch/bad-parser:$tool_path
echo 412 >"$scratch/next-pid"
if smoke; then die "a failed preflight parser passed"; fi
expect_mutations ''
output_line 'FAIL inspection parser failed: awk'
output_line 'Nothing was changed.'

fixture parser-fails-after-start
tool_path=$scratch/bad-parser:$tool_path
: >"$scratch/pid"
echo Running >"$scratch/state"
if smoke; then die "a failed live parser passed"; fi
expect_mutations 'tailscale start
tailscale stop'
output_line 'FAIL inspection parser failed: awk'
output_line 'PASS restore the stopped tailscale service'
expect_pid ''
echo 'PASS failed inspection parsers stop the test'

fixture named-table-route
mkdir -p "$SMOKE_TEST_ROOT/etc/iproute2"
printf '# Reserved for Tailscale\n52\tsubscale_table\n' >"$SMOKE_TEST_ROOT/etc/iproute2/rt_tables"
echo Running >"$scratch/state"
if smoke; then die "leftover route in named table 52 passed"; fi
output_line 'PASS route table 52 has routes'
output_line 'FAIL route table 52 empty after stop and cleanup'
expect_pid 412
echo 'PASS leftover route in a named table 52 is detected'

fixture stop-fails
if smoke; then die "failed stop passed"; fi
expect_mutations 'tailscale stop'
output_line 'FAIL init script stops the existing tailscaled'
expect_pid 410

fixture final-stop-fails
if smoke; then die "failed final stop passed"; fi
expect_mutations 'tailscale stop
tailscale start
tailscale stop'
output_line 'FAIL init script stops tailscaled'
expect_pid 411
echo 'PASS stop fails'

fixture slow-stop
echo Running >"$scratch/state"
if smoke; then die "stop timeout passed"; fi
expect_mutations 'tailscale stop
tailscale start'
output_line 'FAIL init script stops the existing tailscaled'
output_line 'NOTE waiting up to 60 seconds for the pending tailscale stop to finish.'
output_line 'PASS restore the running tailscale service'
expect_pid 411
echo 'PASS slow stop restores the service'

fixture stop-never-completes
echo Running >"$scratch/state"
if smoke; then die "stalled stop passed"; fi
expect_mutations 'tailscale stop'
output_line 'FAIL tailscale may stop shortly. Run /etc/init.d/tailscale start by hand.'
expect_pid 410
echo 'PASS stalled stop prints manual recovery'

fixture start-fails
if smoke; then die "old PID passed the start check"; fi
expect_mutations 'tailscale stop
tailscale start'
output_line 'FAIL init script starts tailscaled'
expect_pid 410
echo 'PASS start fails with an old PID'

fixture interrupted
: >"$scratch/pid"
killed_at 1 'tailscale start'
expect_mutations 'tailscale start
tailscale stop'
output_line 'FAIL test interrupted'
output_line 'PASS restore the stopped tailscale service'
expect_pid ''
echo 'PASS interrupted'

fixture killed-stopping
echo Running >"$scratch/state"
killed_at 1 'tailscale stop'
expect_mutations 'tailscale stop
tailscale start'
output_line 'FAIL test interrupted'
output_line 'NOTE waiting up to 60 seconds for the pending tailscale stop to finish.'
output_line 'PASS restore the running tailscale service'
expect_pid 411
echo 'PASS killed while the old daemon stops'

# The fourth tailscaled lookup is start's check that the old daemon has gone.
fixture killed-stopped
killed_at 4 'pidof tailscaled'
expect_mutations 'tailscale stop
tailscale start'
output_line 'FAIL test interrupted'
output_line 'PASS restore the running tailscale service'
expect_pid 411
echo 'PASS killed after the old daemon stopped'

fixture killed-started
: >"$scratch/pid"
killed_at 1 'ip link show tailscale0'
expect_mutations 'tailscale start
tailscale stop'
output_line 'FAIL test interrupted'
output_line 'PASS restore the stopped tailscale service'
expect_pid ''
echo 'PASS killed while the started daemon is tested'

fixture killed-login
: >"$scratch/pid"
printf '%s\n' test-auth-key >"$scratch/key"
killed_at 1 'tailscale up *' --auth-key-file "$scratch/key"
expect_mutations "tailscale start
tailscale up --auth-key file:$scratch/key --timeout 60s
tailscale logout
tailscale stop"
output_line 'FAIL test interrupted'
output_line 'PASS tailscale logout after the login test'
output_line 'PASS restore the stopped tailscale service'
[ "$(cat "$scratch/state")" = NeedsLogin ] || die "node is still logged in"
expect_pid ''
echo 'PASS killed during login'

fixture killed-cleanup
killed_at 1 'tailscaled --cleanup'
expect_mutations 'tailscale stop
tailscale start
tailscale stop
tailscaled --cleanup
tailscale start'
output_line 'FAIL test interrupted'
output_line 'PASS restore the running tailscale service'
expect_pid 412
echo 'PASS killed during cleanup'

fixture running-logged-out
smoke || die "smoke test failed"
passed
expect_mutations 'tailscale stop
tailscale start
tailscale stop
tailscaled --cleanup
tailscale start'
expect_pid 412
echo 'PASS happy path, was running and logged out'

fixture login-with-key
: >"$scratch/pid"
printf '%s\n' test-auth-key >"$scratch/key"
smoke --auth-key-file - <"$scratch/key" || die "login test failed"
passed
output_line 'PASS tailscale up --auth-key'
output_line 'PASS tailscale logout after the login test'
copied_key=$(sed -n 's/^tailscale up --auth-key file:\([^ ]\+\) --timeout 60s$/\1/p' "$scratch/calls")
case $copied_key in
"$scratch"/tmp.*/key) ;;
*) die "missing temporary file: argument" ;;
esac
[ ! -e "${copied_key%/key}" ] || die "temporary key directory was retained"
if grep -qF test-auth-key "$scratch/calls" "$scratch/output"; then die "key text exposed"; fi
[ "$(grep -cxF 'tailscale logout' "$scratch/calls")" -eq 1 ] || die "expected one logout"
[ "$(cat "$scratch/state")" = NeedsLogin ] || die "node is still logged in"
expect_pid ''
echo 'PASS happy path with a key'

fixture preflight-only
echo Running >"$scratch/state"
smoke --preflight-only || die "preflight-only failed"
passed
expect_mutations ''
output_line "NOTE restarting the tailscale service will interrupt this node's tailnet connection."
expect_pid 410
echo 'PASS --preflight-only'
