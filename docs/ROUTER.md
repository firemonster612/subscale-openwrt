# Subscale on the SmartOS router

The SmartOS router firmware is an OpenWrt derivative for an aarch64 Cortex-A53 router. It ships
Tailscale 1.102.3 as the opkg package `tailscale`, and a vendor package, `tailscalevpn`, whose
scripts drive it. This document describes what that firmware expects from its Tailscale package,
how Subscale's package meets it, what the router build leaves out, and how to test the package
on a device. The router build has run on one SmartOS router for throughput measurements
([data path](parity/data-path.md)); the checks below have not been run on a device yet. To test
the package on your own router, follow [TESTING.md](TESTING.md).

## What the firmware expects

These facts were read from a running router (SmartOS 26.9.0.101, read-only) and from the
firmware's build tree.

### Files

| Path | What it is |
| --- | --- |
| `/usr/sbin/tailscaled` | The daemon, which is also the CLI when invoked as `tailscale`. |
| `/usr/sbin/tailscale` | A symlink to `tailscaled`. |
| `/usr/libexec/tailscaled` | A shell wrapper that runs `/usr/sbin/tailscaled "$@"` with stderr merged into stdout, so procd logs routine output at `daemon.info` under the ident `tailscaled`. |
| `/etc/init.d/tailscale` | The procd init script, `START=80`. |
| `/etc/config/tailscale` | UCI settings, an opkg conffile. |
| `/lib/upgrade/keep.d/tailscale` | Lists `/etc/tailscale/`, so a firmware upgrade keeps the state. |

The state lives in `/etc/tailscale`, which the vendor's init script turns into a symlink to
`/FLASH/persist/etc/tailscale`. The daemon's socket is `/var/run/tailscale/tailscaled.sock`.

The router build omits the network map cache (`cachenetmap`), so the daemon waits for the
control server after every start. The full profile keeps it.

### Init script and UCI options

All options sit in the section `settings` of `/etc/config/tailscale`:

| Option | Default | Effect |
| --- | --- | --- |
| `port` | `41641` | Passed as `--port`, the WireGuard UDP port. |
| `state_file` | `/etc/tailscale/tailscaled.state` | Passed as `--state`. |
| `fw_mode` | `nftables` | Exported to the daemon as `TS_DEBUG_FIREWALL_MODE`; `iptables` is the other value. |
| `log_stdout`, `log_stderr` | `1` | Whether procd logs the daemon's output. |

The init script exports `TS_NO_LOGS_NO_SUPPORT=true` for every daemon run, which turns off log
uploads. It runs `tailscaled --cleanup` before starting and again in `stop_service`, which procd
calls before it stops the instance. It starts `/usr/libexec/tailscaled --port <port> --state
<state_file>` with respawn. opkg's standard maintainer scripts enable and start the service on
install and stop and disable it on removal; during an upgrade they only stop and start it.

### What the vendor integration uses

The `tailscalevpn` scripts run these commands:

- `tailscale up --reset --timeout 1s`, `tailscale up --auth-key <key>`, `tailscale down` and
  `tailscale logout`.
- `tailscale set` with `--accept-routes`, `--hostname`, `--advertise-exit-node`,
  `--advertise-routes=<cidr,...>`, `--exit-node-allow-lan-access` and `--exit-node <node>`, each
  also in its `=false` or empty form.
- `tailscale status --json`, read with `jq` for `.TUN` (must be `true`), `.BackendState`
  (`Running`, `NeedsLogin` or anything else) and `.AuthURL`.

Around the daemon they rely on:

- The TUN device `tailscale0`. A UCI network interface `tailscale` (`device 'tailscale0'`,
  `proto none`) and a firewall zone `tailscale` are built on it, and a hotplug script reacts to
  the interface coming up.
- Route table 52, the daemon's. The vendor monitor deletes any default route that appears in it,
  and routes exit traffic through its own table 54 (`ip route add default dev tailscale0 table
  54`, with `ip rule` preference 6660).
- The nftables chain `ts-input` in table `ip filter`. The monitor runs
  `nft -a -n list chain ip filter ts-input`, finds the rule that drops `100.64.0.0/10` and deletes
  it by handle.

## The package

`make ipk` builds `build/ipk/balanced/tailscale_1.104.7+u1-r1_aarch64_cortex-a53.ipk` with the
dev container (`tools/dev make ipk`), from the balanced tier ([TIERS.md](TIERS.md)).
`PROFILE=eco` or `PROFILE=max` builds that tier into `build/ipk/<tier>/` instead. The
switches in [BUILDING.md](BUILDING.md) apply, except `OPT` and the toolchain's, such as
`OMIT=ssh PIPE_TX_DEPTH=4`. The firmware's build system is not needed.

- **Name.** The package keeps the stock name `tailscale` with the stock Provides
  (`tailscale-any, tailscaled`), so `opkg install` replaces the stock package as an ordinary
  upgrade, the conffile and the keep list carry over, and anything that looks for the package
  `tailscale` still finds it. A separate name with Conflicts would make every switch a remove
  followed by an install, during which the vendor integration has no daemon.
- **Version.** `1.104.7+u1-r1`: the Tailscale release whose behaviour it mirrors, then our own
  revision of the port (`+u1`), then the package revision. opkg orders it above the stock
  1.102.3 and above a stock 1.104.7, and below any later stock release. The binary is stamped
  from it (`OPENWRT_VERSION`, [Version stamping](parity/router.md#version-stamping-deliberate)) the way the
  stock package stamps Tailscale, so `tailscale version` prints `1.104.7`, then `long version: 1.104.7-1 (OpenWrt; Subscale u1)`,
  then `go version: none`. `tailscale status --json` and the control server see the long
  version.
- **Depends.** The stock `libc, ca-bundle, kmod-tun`, plus the firmware package of each shared
  library the binary loads. `tools/ipk.sh` reads the binary's `NEEDED` entries and maps each
  library to its package, so the list follows the build: a profile that keeps QR codes also
  loads libz and depends on `zlib`.
- **Files and scripts.** The same paths, modes and symlink as the stock package, the same
  conffile and keep list, and the same opkg maintainer scripts. The init script, the UCI defaults
  and the wrapper are in `packaging/openwrt/subscale/files/`. The init script is rewritten
  after the OpenWrt packages feed's script, under that script's Apache-2.0 notice, and keeps its
  options, flags and environment.

`make ipk-check`, which `make check` runs, compares the package with the stock package from the
SDK: archive layout, file set, modes, symlink, conffiles, keep list, maintainer scripts, Provides,
UCI defaults, and that the version upgrades the stock one. It checks that Depends covers every
library the binary needs by looking the libraries up in the firmware's own library packages,
that the stamped binary passes the size gate, that the scripts pass `sh -n` and shellcheck, and
that `tailscaled --version`, `tailscale version` and `tailscale version --json` print the stamped
version under qemu against the firmware's root filesystem.

### Installing, going back and removing

Check that the libraries are installed as packages, since opkg resolves Depends by package:

```sh
opkg list-installed | grep -E '^(libopenssl3|libsodium|libzstd|ca-bundle|kmod-tun) '
```

Copy the package to the router (`scp -O` if the router's SSH server has no SFTP) and install it
over the stock package:

```sh
opkg install /tmp/tailscale_1.104.7+u1-r1_aarch64_cortex-a53.ipk
opkg flag hold tailscale    # keep `opkg upgrade` from replacing it with a newer stock package
```

To go back to the stock package, install the stock file. Save it first with `opkg download
tailscale`, or take it from `bin/packages/aarch64_cortex-a53/packages/` in the firmware build
([TESTING.md](TESTING.md#7-roll-back-to-stock)):

```sh
opkg flag user tailscale
opkg install --force-downgrade /tmp/tailscale_1.102.3-r1_aarch64_cortex-a53.ipk
```

`opkg remove tailscale` removes either package. The state in `/etc/tailscale` is not part of the
package, so the node stays logged in across all three operations. That the stock daemon reads a
state file written by ours is expected, since the formats match the reference, but untested.

### Building inside the firmware tree

`packaging/openwrt/subscale/` is the same package for the firmware's build system. Link it into
the tree or a local feed (linking matters: the Makefile finds the repository through its own
location, or through `SUBSCALE_SRC`), remove the packages feed's `tailscale` so that only one
source defines the binary package, and select `Network → VPN → tailscale`. The Kconfig choice
`SUBSCALE_PROFILE_ECO`, `SUBSCALE_PROFILE_BALANCED` (the default) or `SUBSCALE_PROFILE_MAX`
selects the tier, and `SUBSCALE_SWITCHES` ("Extra build switches") takes switches from
[BUILDING.md](BUILDING.md) that override it. The Makefile copies the sources, builds with the tree's cross compiler and staging directory, and installs the files
from `files/`. For the stock OpenWrt SDK commands, see [Building on OpenWrt](BUILDING.md#on-an-openwrt-router).

## Features on the router

"Router" says whether the balanced tier, the package's default, builds the feature. "Verified by" names the harness
scenario or check that compares it with Tailscale's own client; scenarios use the full build
unless marked router. No row has been verified on a device.

| Feature | Router | Verified by | On a device |
| --- | --- | --- | --- |
| `--port`, `--state`, `--cleanup` flags | yes | daemon `--help` parity (`daemon-help.py`); `--cleanup` after a SIGKILL by `cleanup` | no |
| `TS_DEBUG_FIREWALL_MODE` nftables, iptables, auto | yes | `netfilter` | no |
| `ts-input`, `ts-forward`, `ts-postrouting` chains and their rules | yes | `netfilter`, `netfiltertransactioncheck` | no |
| TUN device `tailscale0` | yes | `routercheck`, `netfilter` | no |
| Route table 52 and its rules | yes | `exit-node`, `routercheck` | no |
| `tailscale up --auth-key`, `--reset`, `--timeout`, `down`, `logout` | yes | `prefs-flags`, `lifecycle`, `key-rotation`, `up-status` (router) | no |
| `tailscale set` flags the vendor uses | yes | `prefs-flags` | no |
| `tailscale status --json` (`TUN`, `BackendState`, `AuthURL`) | yes | `up-status` (router) | no |
| Subnet routes, advertised and accepted | yes | `prefs-flags`, `ping-subnet` | no |
| Exit node, offered and used | yes | `exit-node`, `exit-node-dns` | no |
| Tailscale SSH (kernel TUN) | yes | `ssh_*` (router) | no |
| MagicDNS and the OS resolver | yes | `dns-os`, `dns-cli` | no |
| UPnP, NAT-PMP and PCP port mapping | yes | `portmapcheck` | no |
| Peer relay client | yes | `peer-relay` | no |
| Peer relay server | no | `peer-relay` | no |
| Serve, Funnel, `tailscale cert` | no | `serve-cli`, `us-funnel`, `cert-renew` | no |
| Tailnet Lock | no | `lock-*` | no |
| Taildrop | no | `taildrop` | no |
| Userspace networking | no | `us-*` | no |
| Log uploads (logtail) | no; the init script disables them anyway | `logtail` | no |
| Control-to-node requests (c2n) | no | `c2n` (router) | no |

## What the balanced tier omits and why

The package builds the balanced tier ([TIERS.md](TIERS.md)); `PROFILE=eco` builds the smaller
one for devices with less flash and RAM. `make size` prints each tier's stripped bytes and gates
balanced at `ROUTER_CEILING` in `tools/checks/budget.py`. `tools/profiles.txt` lists the omitted feature tags and the reason for
each. In short:

- Userspace networking (`netstack`) and the features that need it: Serve and Funnel, the web
  client, the outbound SOCKS5 and HTTP proxies. The router uses kernel TUN.
- `acme` (`tailscale cert`), which the pinned reference cannot build once userspace networking
  is omitted.
- Taildrop and QR codes, to fit the size gate.
- Taildrive, the Linux tray and the appliance provisioning commands, for headless router builds.
- Tailnet Lock, log uploads (logtail, about 12 KB of code and a 64 KiB RAM ring), the peer relay
  server and control-to-node requests (c2n), which do not fit the space left.
- The network map cache (`cachenetmap`, about 9.6 KB), which runs only when control grants
  `cache-network-maps` and matters only when the router must start without control.
- Small features with little use on a router: `debug`, `debugportmapper`, `doctor`,
  `clientmetrics`, `syslog`, `syspolicy`, shell completion, HuJSON config files, `kube`, `bird`,
  and the tags that depend on these.
- App connectors and TPM state sealing, which serve fleets and desktops.

The stock package omits less (it keeps, for example, Serve, the web client and Tailnet Lock), so
a router user who relies on one of these should install the max tier.

`make DERP_REGIONS=n` sets the relay region limit (default 4, minimum 1). Each extra slot reserves 25,064 bytes of
static storage on aarch64, untouched until dialed, and adds about 60 KiB of memory while its TLS connection is up.

## Known gaps

- When control asks for a ping reply at an ordinary HTTP(S) URL instead of over its Noise
  channel, the reference posts the reply there; this daemon logs the request and sends nothing
  ([c2n](parity/c2n.md#c2n)). This applies to every build.
- Throughput is far below the reference's. On an x86_64 workstation (Ryzen 9 7945HX) with kernel
  TUN, two of our nodes moved 130 to 138 MB/s of TCP between each other, against 1157 to
  1309 MB/s for two reference nodes (medians, measured at commit 6ba02f5, before the data path
  stage 1 changes). On a four-core Cortex-A73 SmartOS router it matched or beat the stock
  1.102.3 package; see [data path](parity/data-path.md).

## Testing on a device

`packaging/openwrt/smoke-test.sh` checks an installed package on the router. Copy it over and
run it as root. Stop the vendor monitor before the test phase because it changes routes and
firewall rules while it runs.

```sh
sh /tmp/smoke-test.sh --preflight-only
/etc/init.d/tailscalevpn stop
sh /tmp/smoke-test.sh
sh /tmp/smoke-test.sh --auth-key-file /tmp/key   # or: --auth-key-file - < key
/etc/init.d/tailscalevpn start
```

It prints one PASS, FAIL or SKIP line per check and exits non-zero if a check failed. A read-only
preflight checks root access, the installed package, the binaries and required tools, and records
the service state. It accepts the standalone `subscale` package, or the firmware's `tailscale`
package with the Subscale `+u` version mark. Use `--preflight-only` to stop after these checks.

The test phase restarts the service, interrupting an active tailnet connection. It checks that the
init script starts a new daemon, `tailscale0` appears, and `tailscale status --json` has the fields
the vendor monitor reads. On a logged-in node it checks
route table 52, its rules, the chains for the configured `fw_mode` and the `100.64.0.0/10` drop
rule. Then it stops the service, runs `tailscaled --cleanup` and checks that no interface,
table 52 route or rule, or chain is left. On exit or interruption, it restores whether the
service was running or stopped and preserves the boot-time enable setting.

If you pass `--auth-key-file` and the node needs a login, the script logs in with the key, runs the
logged-in checks and logs out as part of restoration. The key goes to `tailscale up` as
`file:<path>` and is never printed or put on a command line. Use an ephemeral key.
Do not log the node in or out by hand while the test runs with `--auth-key-file`.
