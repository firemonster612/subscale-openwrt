<img src="assets/icon.svg" width="64" height="64" alt="">

# Subscale

Subscale is a reimplementation of the Tailscale client, the `tailscaled` daemon and the
`tailscale` CLI, in C for small Linux devices such as OpenWrt routers. It aims to behave exactly
like Tailscale v1.104.7: the same flags, CLI output, local API, state file and wire formats. It is
one binary that links the firmware's OpenSSL, libsodium and libzstd: on aarch64, about 1.6 MB
with every feature, 638 KB for the balanced tier and 517 KB for eco.

Subscale is not affiliated with or endorsed by Tailscale Inc. It is a client only: it talks to
a Tailscale coordination server and to other Tailscale nodes, and it does not replace either.

Subscale is experimental. It is under the BSD-3-Clause licence ([LICENSE](LICENSE)); vendored
and ported code keeps its own licence, listed in [third_party/NOTICES](third_party/NOTICES).

Testing it on your own router? Start with [docs/TESTING.md](docs/TESTING.md): which routers
are supported, how to back up, install, check, collect logs, roll back and report a bug.

## Status

Most of the client is implemented: login and the node lifecycle, WireGuard over kernel TUN and
userspace networking, DERP relays and NAT traversal, subnet routes, exit nodes, MagicDNS and the
OS resolver, the Linux firewall in nftables and iptables modes, Tailscale SSH, Taildrop, Serve
and Funnel, `tailscale cert`, Tailnet Lock, app connectors, log uploads, the peer relay client
and server, control-to-node requests and node key rotation. The full build also includes
Taildrive, `routecheck`, `configure kubeconfig` and a partial web client.
`tailscale update` checks
for a new version but never installs one, because it would replace this binary with Go's.
[docs/PARITY.md](docs/PARITY.md) tracks every command and endpoint, and the known differences in
each; [docs/ROADMAP.md](docs/ROADMAP.md) plans the rest.

Most verification runs in the test harness, against Tailscale's own test control server and DERP
server and against the reference client. Outside it, the router build has run on one aarch64
SmartOS router with four Cortex-A73 cores, where it moved 108 to 144 MB/s with 1.9 MB of
anonymous RSS ([data path](docs/parity/data-path.md)). The MIPS builds have run only under QEMU.

## Size and memory

| Measure | Limit | Where it is checked |
| --- | --- | --- |
| Stripped binary, balanced tier, aarch64, shared libraries excluded | `ROUTER_CEILING` in `tools/checks/budget.py` | `tools/dev make size`, which prints every profile's size |
| Stripped binary, full build | none; kept as small as reasonably possible | `tools/dev make size` |
| Peak anonymous RSS (`RssAnon`) per daemon | 3 MiB | every harness scenario |
| Peak total RSS (`VmHWM`) per daemon | 8 MiB | every harness scenario |

`tools/checks/budget.txt` holds the last recorded size of each build and module. The harness
writes each scenario's peaks to `rss.txt` (see `harness/README.md`). Memory is measured on
x86_64 in the harness, not on a router.

## Building

To build and install on an ordinary Linux machine or for a router, see [docs/BUILDING.md](docs/BUILDING.md).

Development runs in a Docker dev container through `tools/dev`, which builds the image on first
use and mounts the checkout at `/work`.

```sh
tools/dev make                       # x86_64 musl build and test binaries
tools/dev make TARGET=sos-aarch64    # the router product, build/sos-aarch64/subscaled
tools/dev make quick                 # format, static checks, budgets and unit tests
tools/dev make check                 # everything, including the scenarios; takes a while
```

The aarch64 product needs the SmartOS SDK, the firmware's OpenWrt `staging_dir`. Set
`SUBSCALE_SDK` to its path on the host; `tools/dev` mounts it read-only at `/sdk`. It has no
default. Without it, `tools/dev` prints a note, the aarch64 builds, `make ipk` and
`make ipk-check` report SKIP, and `make size` gates x86_64 text instead. To build a package
without the SmartOS SDK, use the stock OpenWrt SDK as in
[docs/BUILDING.md](docs/BUILDING.md#on-an-openwrt-router).

Features can be left out at compile time with the reference's `ts_omit_*` tag names, for example
`make OMIT=ssh,taildrop`. Three resource tiers preset features, peer limits and threads:
`make PROFILE=eco` for the smallest devices, `balanced` for home routers and `max` for
everything ([docs/TIERS.md](docs/TIERS.md)). A build without a feature behaves like the
reference built with the same tags.

## Installing on SmartOS or OpenWrt

To test on your own router, follow [docs/TESTING.md](docs/TESTING.md). With the SmartOS SDK,
`tools/dev make ipk` builds an opkg package of the balanced tier in `build/ipk/balanced/`
(`PROFILE=eco` or `PROFILE=max` for the others), and `tools/dev make ipk-check` checks it against the
firmware's stock package. The package is a drop-in replacement for the firmware's `tailscale`
package: same name, files, init script and settings, with a higher version. On the router:

```sh
opkg install /tmp/tailscale_1.104.7+u1-r1_aarch64_cortex-a53.ipk
opkg flag hold tailscale
```

The package keeps the stock name, so it replaces the stock package and cannot sit beside it.
To go back to the stock package, run `opkg flag user tailscale` and install the stock file with
`opkg install --force-downgrade`. The login state in `/etc/tailscale` stays in place.
[docs/ROUTER.md](docs/ROUTER.md) explains the firmware's expectations, the package, what the
router build leaves out, the known gaps and the device smoke test. `packaging/openwrt/subscale`
holds the same package for the firmware's own build system. The separate
[OpenWrt feed recipe](docs/BUILDING.md#standalone-openwrt-packages-feed) builds a package
named `subscale` that conflicts with `tailscale`.

## Using it

The CLI is Tailscale's, so its documentation applies. A few examples:

```sh
tailscale up --auth-key file:/etc/tailscale/authkey --advertise-routes=192.168.1.0/24
tailscale status --json
tailscale set --exit-node=100.101.102.103 --exit-node-allow-lan-access
```

The daemon takes the reference's flags, for example
`tailscaled --state=/etc/tailscale/tailscaled.state --port=41641`. When the binary is invoked as
`tailscale` (a symlink), it runs the CLI; under any other name it runs the daemon.

## How parity is tested

The harness in `harness/` starts Tailscale's own test control server and DERP server, runs
nodes in network namespaces, drives them through the CLI and records a normalized transcript.
Each scenario runs with reference nodes and with ours, and the transcripts must match; mixed
runs pair our nodes, CLI or daemon with the reference's to catch interoperability bugs. Oracle
fuzzing feeds the same random inputs to the reference's Go code and to ours and compares the
results for every parser, codec and crypto routine. [harness/README.md](harness/README.md)
describes both.

## Further reading

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): the design, the build, feature flags and memory.
- [docs/PARITY.md](docs/PARITY.md): what matches the reference, what differs, and the proof
  for each.
- [docs/TESTING.md](docs/TESTING.md): testing on your own router.
- [docs/ROUTER.md](docs/ROUTER.md): the SmartOS router package.
- [docs/QR.md](docs/QR.md): QR codes for `up --qr` and `login --qr`.
- [docs/ROADMAP.md](docs/ROADMAP.md): the plan for the features not built yet.
- [third_party/NOTICES](third_party/NOTICES): every vendored or ported component, its licence
  and copyright.
- [AGENTS.md](AGENTS.md): the project's rules, limits and commands, written for coding agents.
