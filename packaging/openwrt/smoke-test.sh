#!/bin/sh
# Smoke-test the installed Subscale package on a SmartOS or OpenWrt router (docs/ROUTER.md).
# Run as root: sh smoke-test.sh [--preflight-only] [--auth-key-file PATH | --auth-key-file -]
#
# Prints one PASS, FAIL or SKIP line per check and exits non-zero if any check failed.
# After preflight passes, it restarts the tailscale service and restores its running state.
# With --auth-key-file it logs in only if the node needs a login, then logs out again.
# Do not log the node in or out by hand while the test runs with --auth-key-file.
# The key is passed to tailscale as file:PATH, never on a command line or to the terminal.
# SMOKE_TEST_ROOT prefixes router paths for the script's own test.
set -u

init=${SMOKE_TEST_ROOT:-}/etc/init.d/tailscale
daemon=${SMOKE_TEST_ROOT:-}/usr/sbin/tailscaled
loader=${SMOKE_TEST_ROOT:-}/lib/ld-musl-aarch64.so.1
socket=${SMOKE_TEST_ROOT:-}/var/run/tailscale/tailscaled.sock

failures=0
pass() { echo "PASS $*"; }
fail() {
    echo "FAIL $*"
    failures=$((failures + 1))
}
skip() { echo "SKIP $*"; }
# check DESCRIPTION COMMAND...: PASS or FAIL by the command's exit status.
check() {
    what=$1
    shift
    if "$@" >/dev/null 2>&1; then pass "$what"; else fail "$what"; fi
}
# within SECONDS COMMAND...: retry the command once a second until it succeeds.
within() {
    left=$1
    shift
    until "$@" >/dev/null 2>&1; do
        [ "$left" -gt 0 ] || return 1
        left=$((left - 1))
        sleep 1
    done
}
daemon_pids() { pidof tailscaled || [ "$?" -eq 1 ]; }
stopped() {
    current_pids=$(daemon_pids) && [ -z "$current_pids" ]
}
started() {
    current_pids=$(daemon_pids) || return 1
    for pid in $current_pids; do
        case " $was_pids $stop_pids " in
        *" $pid "*) ;;
        *) return 0 ;;
        esac
    done
    return 1
}
# Inspections tell a missing resource from a command that could not look. Each lists every
# resource of its kind and exits 0 if the one it wants is there and 1 if not. When the
# listing fails it FAILs naming the command and exits 2.
inspect() {
    listing=$("$@" 2>/dev/null) && return 0
    fail "inspection failed: $*"
    return 2
}
# awk can exit 1 on error, so its inspections use 3 to mean absent.
parse_listing() {
    absent_status=$1
    shift
    printf '%s\n' "$listing" | "$@"
    case $? in
    0) return 0 ;;
    "$absent_status") return 1 ;;
    *)
        fail "inspection parser failed: $1"
        return 2
        ;;
    esac
}
tailscale0_link() {
    inspect ip -o link show || return 2
    parse_listing 1 grep -q '^[0-9]*: tailscale0[:@]'
}
# A table with no routes left does not exist, and listing it alone fails on newer kernels.
table52_routes() {
    inspect ip route show table all || return 2
    tables=${SMOKE_TEST_ROOT:-}/etc/iproute2/rt_tables
    set --
    if [ -f "$tables" ]; then
        set -- "$tables"
    fi
    # shellcheck disable=SC2016 # The dollar expressions are awk fields.
    parse_listing 3 awk '
        FILENAME != "-" {
            if ($1 == 52 && NF >= 2) names[$2] = 1
            next
        }
        {
            for (i = 1; i < NF; i++)
                if ($i == "table" && ($(i+1) == 52 || $(i+1) in names)) found = 1
        }
        END { if (!found) exit 3 }' "$@" -
}
table52_rules() {
    inspect ip rule show || return 2
    parse_listing 1 grep -q 'lookup 52'
}
# expect present|absent DESCRIPTION INSPECTION...: PASS or FAIL by what the inspection finds.
# An inspection that could not look stops the test.
expect() {
    want=$1
    what=$2
    shift 2
    found=0
    "$@" || found=$?
    case $found in
    0) found=present ;;
    1) found=absent ;;
    *) exit 1 ;;
    esac
    if [ "$found" = "$want" ]; then pass "$what"; else fail "$what"; fi
}

read_status() {
    state=
    test -S "$socket" &&
        status_json=$(tailscale status --json --peers=false 2>/dev/null) &&
        state=$(printf '%s\n' "$status_json" | jq -r .BackendState) || return 1
    [ -n "$state" ] && [ "$state" != null ]
}
status_ready() { read_status && [ "$state" != NoState ]; }

finish() {
    echo "$failures check(s) failed"
    [ "$failures" -eq 0 ]
}

key_file=
preflight_only=false
while [ "$#" -gt 0 ]; do
    case $1 in
    --preflight-only) preflight_only=true ;;
    --auth-key-file)
        key_file=${2:?--auth-key-file needs a path or -}
        shift
        ;;
    *)
        echo "usage: $0 [--preflight-only] [--auth-key-file PATH | --auth-key-file -]" >&2
        exit 2
        ;;
    esac
    shift
done

# Read-only preflight.
check "running as root" test "$(id -u)" = 0
if version=$(opkg list-installed subscale 2>/dev/null) && [ -n "$version" ]; then
    pass "installed package: $version"
elif apk info -e subscale >/dev/null 2>&1; then
    pass "installed package: subscale"
elif version=$(opkg list-installed tailscale 2>/dev/null) && [ -n "$version" ]; then
    case $version in
    *+u*) pass "installed package: $version" ;;
    *) fail "installed package is not Subscale: $version" ;;
    esac
else
    fail "no subscale or tailscale package installed"
fi
check "shared libraries resolve" "$loader" --list "$daemon"
if version=$("$daemon" --version 2>&1); then
    pass "tailscaled --version: $(echo "$version" | head -n 1)"
else
    fail "tailscaled --version exits non-zero: $version"
fi
check "tailscale version (the CLI through the symlink)" tailscale version
fw_mode=$(uci -q get tailscale.settings.fw_mode 2>/dev/null) || fw_mode=nftables
case $fw_mode in
iptables)
    firewall_tool=iptables
    chain() {
        inspect iptables -t "$1" -S || return 2
        parse_listing 1 grep -qxF -- "-N $2"
    }
    cgnat_drop() { iptables -S ts-input | grep -q -- '-s 100.64.0.0/10.*-j DROP'; }
    ;;
*)
    firewall_tool=nft
    chain() {
        inspect nft list chains ip || return 2
        # shellcheck disable=SC2016 # The dollar expressions are awk fields.
        parse_listing 3 awk -v table="$1" -v chain="$2" '
            $1 == "table" { current = $3 }
            $1 == "chain" && current == table && $2 == chain { found = 1 }
            END { if (!found) exit 3 }'
    }
    cgnat_drop() { nft -a -n list chain ip filter ts-input | grep 100.64.0.0/10 | grep -q drop; }
    ;;
esac
chains='filter:ts-input filter:ts-forward nat:ts-postrouting'
for tool in uci jq ip pidof "$firewall_tool"; do
    check "$tool is available" command -v "$tool"
done
enable_result=0
"$init" enabled >/dev/null 2>&1 || enable_result=$?
case $enable_result in
0) was_enabled=enabled ;;
1) was_enabled=disabled ;;
*) fail "could not read whether the tailscale service is enabled" ;;
esac
was_pids=$(daemon_pids 2>/dev/null) || fail "could not read tailscaled PIDs"
# The cleanup checks at the end depend on these inspections; prove each can look.
if [ "$failures" -eq 0 ]; then
    for inspection in tailscale0_link table52_routes table52_rules; do
        "$inspection" || [ "$?" -eq 1 ]
    done
    for c in $chains; do
        chain "${c%:*}" "${c#*:}" || [ "$?" -eq 1 ]
    done
fi

if [ "$failures" -ne 0 ]; then
    echo "Nothing was changed."
    finish
    exit 1
fi

was_state=
if [ -n "$was_pids" ] && read_status 2>/dev/null; then
    was_state=$state
fi
echo "INFO tailscale service is $was_enabled, tailscaled PIDs: ${was_pids:-none}, BackendState: ${was_state:-unknown}"
if [ "$was_state" = Running ]; then
    echo "NOTE restarting the tailscale service will interrupt this node's tailnet connection."
fi
if $preflight_only; then
    finish
    exit $?
fi

pgrep -f tsvpn_mon.sh >/dev/null 2>&1 &&
    echo 'NOTE the vendor monitor tsvpn_mon.sh is running and may change routes and rules; stop it with /etc/init.d/tailscalevpn stop for a clean run.'

# phase names how far the test has taken the service, which is what restore must undo:
#   untouched  nothing asked yet
#   stopping   a stop was asked and tailscaled may still be running
#   stopped    tailscaled stopped at the test's request
#   starting   a start was asked and tailscaled may not be up yet
#   started    the test's start returned
wait_for_stop() {
    within "$1" stopped || return 1
    phase=stopped
}
stop_service() {
    stop_pids=$(daemon_pids) || return 1
    phase=stopping
    stop_result=0
    "$init" stop >/dev/null 2>&1 || stop_result=$?
    wait_for_stop "$1" && [ "$stop_result" -eq 0 ]
}
start_service() {
    stopped || return 1
    phase=starting
    start_result=0
    "$init" start || start_result=$?
    within 15 started || start_result=1
    phase=started
    [ "$start_result" -eq 0 ]
}

restore_login() {
    if stopped && ! start_service; then
        fail "start tailscaled to restore the login state"
        return
    fi
    if ! within 15 status_ready; then
        fail "read BackendState to restore the login state"
        return
    fi
    if [ "$state" != NeedsLogin ]; then
        if ! tailscale logout >/dev/null 2>&1; then
            fail "tailscale logout after the login test"
            return
        fi
        pass "tailscale logout after the login test"
    fi
}

start_if_stopped() {
    if ! current_pids=$(daemon_pids); then
        fail "read tailscaled PIDs while restoring the service"
    elif [ -z "$current_pids" ]; then
        check "restore the running tailscale service" start_service
    fi
}

restore() {
    trap '' INT TERM HUP
    trap - EXIT
    if [ "$1" -ne 0 ] && [ "$failures" -eq 0 ]; then
        fail "test exited with status $1"
    fi
    # procd can return before the process starts or exits, so let a pending request finish.
    case $phase in
    stopping)
        if [ -n "$was_pids" ]; then
            echo 'NOTE waiting up to 60 seconds for the pending tailscale stop to finish.'
            if ! wait_for_stop 60; then
                fail 'tailscale may stop shortly. Run /etc/init.d/tailscale start by hand.'
            fi
        else
            wait_for_stop 15 || :
        fi
        ;;
    starting)
        within 15 started || :
        phase=started
        ;;
    esac
    if $login_attempted; then
        restore_login
    fi
    # Put the service back as preflight found it. A stop still pending on a service that was
    # running is left to the manual recovery above. On one that was stopped, the stop is asked
    # again, which also cancels a procd start that has yet to produce a PID.
    if [ -n "$was_pids" ]; then
        case $phase in
        stopped | started) start_if_stopped ;;
        esac
    else
        case $phase in
        stopping | started) check "restore the stopped tailscale service" stop_service 15 ;;
        esac
    fi
    if [ -n "$tmp" ]; then
        rm -rf "$tmp" || fail "remove the temporary key directory"
    fi
    finish
    exit $?
}

# The device test starts here. The enabled setting is recorded but start and stop leave it alone.
tmp=
phase=untouched
stop_pids=
login_attempted=false
# A signal can arrive while a check sends a command's output to /dev/null, and the trap runs
# inside that redirection; fd 3 keeps the test's own output for the restore.
exec 3>&1
trap 'restore "$?" >&3 2>&3' EXIT
trap 'fail "test interrupted" >&3; restore 1 >&3 2>&3' INT TERM HUP
if [ "$key_file" = - ]; then
    if ! tmp=$(mktemp -d) || ! (umask 077 && cat >"$tmp/key"); then
        fail "read the auth key from stdin"
        exit 1
    fi
    key_file=$tmp/key
fi

# The init script starts the daemon, which creates the TUN device.
if [ -n "$was_pids" ]; then
    if ! stop_service 10; then
        fail "init script stops the existing tailscaled"
        exit 1
    fi
    pass "init script stops the existing tailscaled"
fi
if ! start_service; then
    fail "init script starts tailscaled"
    exit 1
fi
pass "init script starts tailscaled"
check "TUN device tailscale0 appears" within 15 ip link show tailscale0

# tailscale status --json, with the fields the vendor monitor reads (.TUN, .BackendState, .AuthURL).
if ! within 15 status_ready; then
    fail "read BackendState from tailscale status --json"
    exit 1
fi
if printf '%s\n' "$status_json" | jq -e \
    'type == "object" and .TUN == true and (.BackendState | type == "string") and has("AuthURL")' >/dev/null; then
    pass "tailscale status --json has TUN true, BackendState and AuthURL"
else
    fail "tailscale status --json has TUN true, BackendState and AuthURL"
fi
echo "INFO BackendState is ${state:-unknown}"

if [ -n "$key_file" ] && [ "$state" = NeedsLogin ]; then
    case $was_state in
    '' | NoState | NeedsLogin) ;;
    *)
        fail "the node needed a login after restart but started in $was_state"
        exit 1
        ;;
    esac
    # up can change login state before returning or timing out.
    login_attempted=true
    if tailscale up --auth-key "file:$key_file" --timeout 60s >/dev/null 2>&1; then
        pass "tailscale up --auth-key"
    else
        fail "tailscale up --auth-key"
    fi
    if ! within 15 status_ready; then
        fail "read BackendState after tailscale up"
        exit 1
    fi
elif [ -n "$key_file" ]; then
    skip "login: BackendState is $state, not NeedsLogin"
fi

# Routes and firewall chains exist only while the node is logged in.
if [ "$state" = Running ]; then
    expect present "route table 52 has routes" table52_routes
    expect present "ip rules point at table 52" table52_rules
    for c in $chains; do
        expect present "$fw_mode chain ${c#*:} exists in table ${c%:*}" chain "${c%:*}" "${c#*:}"
    done
    check "ts-input drops 100.64.0.0/10 from other interfaces (the rule the vendor monitor deletes)" cgnat_drop
else
    skip "routes and $fw_mode chains: BackendState is $state; pass --auth-key-file to test them"
fi

# Check cleanup only once the daemon has exited.
if ! stop_service 15; then
    fail "init script stops tailscaled"
    exit 1
fi
pass "init script stops tailscaled"
if ! stopped; then
    fail "tailscaled reappeared before cleanup"
    exit 1
fi
check "tailscaled --cleanup exits 0" env TS_NO_LOGS_NO_SUPPORT=true "$daemon" --cleanup
expect absent "no tailscale0 after stop and cleanup" tailscale0_link
expect absent "route table 52 empty after stop and cleanup" table52_routes
expect absent "no ip rule for table 52 after stop and cleanup" table52_rules
for c in $chains; do
    expect absent "no $fw_mode chain ${c#*:} after stop and cleanup" chain "${c%:*}" "${c#*:}"
done

# EXIT restores the node and prints the final count.
