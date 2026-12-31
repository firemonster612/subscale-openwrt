# Testing Subscale on your router

This guide is for someone trying Subscale on their own OpenWrt router. Subscale is experimental.
It replaces your router's `tailscale` package, so back up first and keep the stock package at
hand.

## 1. Check that your router can run it

Run this on the router:

```sh
cat /etc/openwrt_release      # release and target, for example 24.10.7 and armsr/armv8
opkg print-architecture       # package architecture, for example aarch64_generic
```

| Package architecture | Example targets | Status |
| --- | --- | --- |
| `aarch64_cortex-a53` | SmartOS router | Has run on a real router (four Cortex-A73 cores) |
| other aarch64 | `armsr/armv8`, `mediatek/filogic` | Same code as the tested router, built with the stock SDK; not run on a router |
| `mips_24kc` | `ath79/generic` | Built and unit-tested under QEMU only, never run on a router |
| `mipsel_24kc` | `ramips/mt7621` | Built and unit-tested under QEMU only, never run on a router |
| anything else | | Untested; it may build with the OpenWrt SDK for your target |

These installation steps use opkg (OpenWrt 24.10 or earlier). Installation on firmware
that uses `apk` has not been tested. The
router build's binary is about 600 KB of flash, and the package pulls in `libopenssl`,
`libsodium`, `libzstd`, `ca-bundle` and `kmod-tun` if they are missing. The test harness holds
the daemon to 3 MiB of its own RAM (8 MiB with shared libraries) with up to 1,000 peers.

## 2. Get a package

Pick one:

- Ask the maintainer for a prebuilt `.ipk`. Send them the output of the two commands above.
- Build it yourself with the stock OpenWrt SDK for your release and target, as in
  [Building on an OpenWrt router](BUILDING.md#on-an-openwrt-router). You need an x86_64 Linux
  machine.

The [standalone feed](BUILDING.md#standalone-openwrt-packages-feed) produces
`subscale_1.104.7_p1-r1_<architecture>.ipk`. It conflicts with stock `tailscale`.
The firmware build produces `tailscale_1.104.7+u1-r1_<architecture>.ipk` and replaces
the stock package under the same name.

## 3. Back up the stock package and your state

On the router:

```sh
cd /tmp
opkg update
opkg download tailscale       # saves the stock tailscale_<version>_<architecture>.ipk here
tar czf /tmp/tailscale-state.tgz -C /etc/tailscale/ .
cp /etc/config/tailscale /tmp/tailscale.uci
```

`/tmp` is cleared when the router reboots, so copy the three files to your computer:

```sh
scp -O 'root@192.168.1.1:/tmp/tailscale_*.ipk' 'root@192.168.1.1:/tmp/tailscale-state.tgz' \
  'root@192.168.1.1:/tmp/tailscale.uci' .
```

If `opkg download` finds no package, your firmware has no feed for it; note the version from
`opkg list-installed tailscale` and plan to roll back with a firmware reset. If `/etc/tailscale`
does not exist, Tailscale was never set up here and there is no state to save.

## 4. Install

Use a LAN connection that will survive stopping Tailscale. After the backup, copy the
matching package to the router's `/tmp` (`scp -O`, as above).

For the standalone `subscale` package, run on the router:

```sh
opkg update
if opkg list-installed tailscale | grep -q '^tailscale - '; then
    /etc/init.d/tailscale stop && opkg remove tailscale
fi
opkg install /tmp/subscale_1.104.7_p1-r1_*.ipk
tailscale version
```

Check the UCI settings and login against your backup before continuing to section 5.

For the firmware replacement named `tailscale`, run on the router:

```sh
/etc/init.d/tailscale stop                       # skip if no stock package is installed
opkg update                                      # so opkg can fetch missing libraries
opkg install /tmp/tailscale_1.104.7+u1-r1_*.ipk
opkg flag hold tailscale                         # keeps `opkg upgrade` from putting stock back
tailscale version
```

opkg treats this as an upgrade: your `/etc/config/tailscale` settings and your login in
`/etc/tailscale` stay. If your stock package is newer than 1.104.7, opkg refuses; add
`--force-downgrade`. The package enables and starts the `tailscale` service. The second line
of `tailscale version` ends in `(OpenWrt; Subscale u1)`. On SmartOS firmware, the vendor's
`tailscalevpn` app drives the new daemon unchanged ([ROUTER.md](ROUTER.md)).

## 5. Log in and check it works

```sh
tailscale up                  # prints a login URL; open it in a browser
```

Or log in with an auth key from the admin console, kept in a file so it stays out of the
process list: `tailscale up --auth-key file:/etc/tailscale/authkey`.

Then check:

```sh
tailscale status              # lists this router and your other devices
ip addr show tailscale0       # has a 100.x.y.z address
tailscale ping <device>       # a device name from status; says "via DERP" or "via <ip:port>"
ping -c 3 <100.x.y.z>         # the device's Tailscale address
```

If you use a subnet route, advertise your LAN, approve the route in the admin console, and
ping a LAN address from another device on your tailnet:

```sh
tailscale set --advertise-routes=192.168.1.0/24
```

Stock OpenWrt also needs a firewall zone that forwards between `tailscale0` and `lan`. It is the
same setup as for the stock package; the
[OpenWrt Tailscale guide](https://openwrt.org/docs/guide-user/services/vpn/tailscale/start)
describes it.

On aarch64, `packaging/openwrt/smoke-test.sh` runs a fuller check of the init script, the
interface, routes and firewall chains. [ROUTER.md](ROUTER.md#testing-on-a-device) explains it.
Its preflight needs the aarch64 musl loader, so it fails on MIPS.

## 6. Collect logs

The daemon logs to the system log under the name `tailscaled`:

```sh
logread -e tailscaled > /tmp/tailscaled.log    # everything since boot
logread -e tailscaled -f                       # follow while you reproduce the problem
```

The router build does not upload logs anywhere. It also leaves out some commands: `cert`,
`serve`, `funnel`, `file`, `lock`, `update`, `drive`, `web`, `debug portmap` and
`debug capture` are not there. These are available and worth attaching:

```sh
tailscale version
tailscale status
tailscale netcheck
tailscale bugreport           # prints a BUG-... marker and writes it into the daemon log
opkg list-installed | grep -E 'subscale|tailscale|openssl|sodium|zstd'
```

`tailscale bugreport` uploads nothing on the router. Its marker shows where in `logread` you
reproduced the problem.

For more detail, run the daemon by hand with `--verbose`:

```sh
/etc/init.d/tailscale stop
TS_DEBUG_FIREWALL_MODE=nftables TS_NO_LOGS_NO_SUPPORT=true \
  tailscaled --port 41641 --state /etc/tailscale/tailscaled.state --verbose 2 2>&1 |
  tee /tmp/tailscaled-verbose.log
# reproduce the problem, press Ctrl-C, then:
tailscaled --cleanup
/etc/init.d/tailscale start
```

Use `iptables` instead of `nftables` if `/etc/config/tailscale` sets `fw_mode 'iptables'`.

`tailscale status --json` and the logs contain your device names and tailnet addresses. Read
them before you post them publicly. Never post an auth key or the files in `/etc/tailscale`.

## 7. Roll back to stock

If you installed `subscale`, stop the service, run `opkg remove subscale`, then install
the saved stock IPK with `opkg install`. For the firmware replacement use these commands:

```sh
/etc/init.d/tailscale stop
opkg flag user tailscale
opkg install --force-downgrade /tmp/tailscale_<stock version>_<architecture>.ipk
```

Copy the stock `.ipk` and your backup from your computer to `/tmp` first. If you have no stock file but your
firmware's feed has the package, `opkg remove tailscale && opkg update && opkg install
tailscale` does the same.

Your login in `/etc/tailscale` stays. The stock daemon should read it, since the formats match,
but this is untested. If the node shows as logged out, or the daemon will not start, restore the
backup:

```sh
/etc/init.d/tailscale stop
tailscaled --cleanup              # removes leftover routes, rules and firewall chains
tar xzf /tmp/tailscale-state.tgz -C /etc/tailscale/
cp /tmp/tailscale.uci /etc/config/tailscale
/etc/init.d/tailscale start
```

If that still fails, run `tailscale up` to log in again.

## 8. Report a bug

Open an issue in the project's GitHub repository, or, if the maintainer sent you the package,
send the report to them directly. One problem per report. Copy this template:

```text
Router model:
Firmware and version:        (cat /etc/openwrt_release)
Package architecture:        (opkg print-architecture)
Package version:             (tailscale version)
Built by:                    maintainer's prebuilt / my own OpenWrt SDK build
Installed over:              stock tailscale <version> / nothing

What I did:
1.
2.

What I expected:

What happened:

Logs:
  logread -e tailscaled      (attach /tmp/tailscaled.log)
  tailscale status
  tailscale netcheck
  bugreport marker:
  smoke-test.sh output, if you ran it:
```

A security problem, such as a way for a peer to reach something it should not, goes to the
maintainer privately, not in a public issue.
