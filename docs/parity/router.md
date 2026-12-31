# Router firmware contract

The eco and balanced tiers omit the browser launcher and, through the project's `STATUS_WEB=0`
make option (`UTS_NO_STATUS_WEB`), the `status --web` page and its listener, about 8 KB
of flash. The reference has no omit tag for them. There `status --web` fails with
`tailscale status --web is not supported` after reading status, `--json` still takes
precedence, and `--listen` and `--browser` are accepted but unused.

Both C backends reinstall the stateful DROP when cycling netfilter on, off and back on.
Tailscale v1.104.7 retains the stateful cache across that cycle and leaves the DROP absent.

Status reports the reference's warming-up warning for up to five seconds after
starting a stopped backend. Reaching Running clears it, including after login.
A daemon restart starts with a fresh health tracker. Stopping during the startup
window resets the reference's timer and leaves the active warning set until the
next start expires or reaches Running.

Status uses the LocalAPI forwarding check for advertised routes that need
forwarding. As the reference's tracker does, it reruns the check at each backend
change and once a minute, so withdrawing the routes clears the warning at once and
enabling forwarding clears it within a minute. The reference's `ts_omit_c2n` closes
over `ts_omit_advertiseroutes` and removes the health check. Our c2n override
keeps route advertising and the explicit LocalAPI diagnostic.

After `up --reset`, the hostname preference is empty and the new control
client advertises the OS hostname. The old map remains visible while the
engine reconnects. A successful `up` observes Running, and a timed-out `up`
can return before that. The router scenario records the command's outcome and
then waits for a live map with the OS hostname before recording status.

Logout clears the profile's netmap immediately. Status can still show unnamed,
offline entries sourced from the reference WireGuard device's retained peers.
We retain the keys of peers with recent outbound activity through down and
logout, and clear them on a fresh map or daemon startup. The C engine does not
export per-peer byte or handshake counters, so these fields remain zero.

The router profile keeps advertising and serving exit routes through the
`advertiseroutes` override in `tools/features.py`. The tagged reference omits
that feature through `ts_omit_c2n`, so `updateFilterLocked` in
`ipn/ipnlocal/local.go` leaves destinations outside the tailnet out of the exit
node's inbound filter. The contract checks the real exit ping against the daemon
on node1. It must succeed through ours and fail through the tagged reference.
All other transcript fields compare directly. A reference with the c2n omission
and its dependencies reproduced the failure, and a reference omitting netstack
and acme forwarded the ping.

# `tailscaled --cleanup` and startup cleanup

The daemon deliberately limits `--state` paths and state paths derived from `--statedir` to 255 bytes,
while the reference uses the OS path limit.

Like the reference (`cmd/tailscaled`, `dns.CleanUp` then `router.CleanUp`), the daemon cleans
up on every start and exits after it with `--cleanup`, status 0 whatever failed:

- DNS: detect the mode, log `dns: using "<mode>" mode`, and close it. Direct mode removes
  `/etc/resolv.tailscale.conf` and moves the backup over a resolv.conf that Tailscale wrote, or
  deletes the backup if something else replaced resolv.conf; the resolvconf modes delete our
  entry. Omitted with `ts_omit_dns`.
- Firewall, unless `--tun=userspace-networking`: iptables then ip6tables (the `INPUT`, `FORWARD`
  and `POSTROUTING` jumps, then the `ts-input`, `ts-forward` and `ts-postrouting` chains), then
  nftables in the kernel's table order, logging `cleanup: delete and flush chain <chain>:
  %!s(<nil>)` for each chain it removes, as the reference's Go formatting prints it. iptables-nft
  can remove nftables chains first, and then the nftables pass logs nothing. Connmark rules in
  `mangle` stay, as in the reference.
- TUN: remove every Tailscale-range address, IPv6 included, from the interface, logging the list.
  A non-persistent TUN is gone once its daemon dies, and the reference then logs `failed to look
  up link "<tun>": Link not found`.
- Not touched: policy rules 5210-5270 and route table 52. The next daemon's router replaces them.

A deleted iptables jump to a missing chain makes iptables-nft exit 2 with "does not exist".
go-iptables reports any exit with its not-exist messages as not-exist, so we do too; the `-C`
check keeps go-iptables' rule that only exit status 1 means absent.

When resolv.conf carries Tailscale's own header, the reference reads its
`.../s/resolvconf-overwrite` link as a resolvconf owner. With a `resolvconf` program installed it
then cleans up in openresolv mode and leaves the backup in place. We match. The router has no
resolvconf, so the `cleanup` scenario runs with the router's tools only. It kills the daemon with
SIGKILL in nftables mode with a normal TUN, and in iptables mode with a persistent TUN that keeps
its addresses, then runs `--cleanup` twice with the CLI side's binary, so the cross pairings clean
up after the other implementation. Error texts from failed iptables or netlink operations are
our own; the scenario covers only successful cleanups.

# Version stamping (deliberate)

`tailscaled --version` and `tailscale version` print the reference's `version.String()`: the short
version, `  long version: <long>`, and `  go version: <runtime>`. The unstamped build prints
exactly what the reference prints when built without stamps, as the harness builds it
(`1.104.7-ERR-BuildInfo`, `go1.27.4`).

`make OPENWRT_VERSION=<PKG_VERSION>-<PKG_RELEASE>` stamps the build, as the packages feed's
Makefile passes `-X version.shortStamp=$(PKG_VERSION)` and `-X 'version.longStamp=$(PKG_VERSION)-
$(PKG_RELEASE) (OpenWrt)'`. `make ipk` and the firmware-tree Makefile pass the package's own
version, `1.104.7+u1-1`, which gives:

```
1.104.7
  long version: 1.104.7-1 (OpenWrt; Subscale u1)
  go version: none
```

The short version is the Tailscale release we mirror, so `majorMinorPatch` and short match a
stamped reference of that release. The long version keeps the stock stamp's
`<release>-<package release> (OpenWrt` shape, so whatever parses the stock string parses ours,
including Tailscale's own `version.AtLeast`, which rejects a `+` after the patch number. The
parenthesis names Subscale and our port revision (`u1`, the `+u1` of the package version), so
`tailscale status --json`, bug reports and the admin console (Hostinfo `IPNVersion`) show which
client runs. As with the reference's stamps there is no commit line.

A C program has no Go runtime, so the third line says `go version: none` instead of inventing
one. It keeps the line and its key, and the first line stays the bare short version for scripts
that read only it. `tailscale version --json` has the same `short` and `long`; the reference's
optional commit fields stay absent, as they are for a stock OpenWrt build from a source tarball.
