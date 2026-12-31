# Building

## On a Linux desktop

Install a compiler, GNU make, Python 3 and the development files for OpenSSL 3, libsodium,
libzstd, zlib, Expat, libnghttp2 and libyaml:

```sh
# Debian or Ubuntu
sudo apt install build-essential python3 pkg-config libssl-dev libsodium-dev libzstd-dev zlib1g-dev libexpat1-dev libnghttp2-dev libyaml-dev
# Fedora
sudo dnf install gcc make python3 pkgconf openssl-devel libsodium-devel libzstd-devel zlib-devel expat-devel libnghttp2-devel libyaml-devel
```

Build, install, start the service and log in:

```sh
make TIER=desktop -j"$(nproc)"
sudo make TIER=desktop install
sudo systemctl daemon-reload
sudo systemctl enable --now tailscaled
sudo tailscale up
```

Give `make install` the same switches as the build, or it builds and installs a different one. It puts
the daemon at `/usr/local/sbin/tailscaled`, links `/usr/local/bin/tailscale` to it, and installs
`tailscaled.service` in `/usr/local/lib/systemd/system`. The unit reads `PORT` and `FLAGS` from
`/etc/default/tailscaled`. If a library is missing, make stops and names the package to install.

The official Tailscale package uses the same unit name, socket and state directory, and systemd
prefers a unit in `/usr/local/lib` over one in `/usr/lib`. Run
`sudo systemctl disable --now tailscaled` and remove the official package before you install. The
daemon also needs `/dev/net/tun`; if it is missing, run `sudo modprobe tun`.

## On an OpenWrt router

Use the OpenWrt SDK for the same release and target as your router's firmware. This example
builds the router profile with the OpenWrt 24.10.7 `armsr/armv8` SDK on Debian 13.
Run it from the Subscale checkout after installing the
[OpenWrt build prerequisites](https://openwrt.org/docs/guide-developer/toolchain/install-buildsystem).
The recipe builds a package named `tailscale`, so use an SDK with only one `tailscale` recipe.

```sh
subscale_src=$PWD
mkdir -p .cache/openwrt
cd .cache/openwrt
base=https://downloads.openwrt.org/releases/24.10.7/targets/armsr/armv8
archive=openwrt-sdk-24.10.7-armsr-armv8_gcc-13.3.0_musl.Linux-x86_64.tar.zst
curl -fsSLO "$base/sha256sums"
curl -fL --retry 2 -o "$archive" "$base/$archive"
grep -F "*$archive" sha256sums | sha256sum -c -
tar -xf "$archive"
cd "${archive%.tar.zst}"

./scripts/feeds update base packages
./scripts/feeds install ca-certificates openssl libsodium zstd
ln -s "$subscale_src/packaging/openwrt/subscale" package/subscale
printf 'CONFIG_PACKAGE_tailscale=m\n' >> .config
make defconfig
make -j8 package/subscale/compile V=s
find bin -name 'tailscale_*.ipk'
```

Copy the resulting IPK to the router. Run these commands on the router from the directory
containing the IPK and substitute the name of your build.

```sh
opkg update
opkg install ./tailscale_1.104.7+u1-r1_aarch64_generic.ipk
tailscale up
```

[ROUTER.md](ROUTER.md) explains the init script and its UCI options.

The check suite also builds the router tier and runs the full unit suite under QEMU for
`ath79/generic` (big-endian `mips_24kc`) and `ramips/mt7621` (little-endian
`mipsel_24kc`). Build the package above for each target. The full unit suite also
links the libraries used by QR codes, Taildrive, Serve and Kubernetes. In each SDK run

```sh
./scripts/feeds install zlib yaml expat nghttp2
make -j6 package/feeds/base/zlib/compile package/feeds/packages/yaml/compile \
  package/feeds/packages/expat/compile package/feeds/packages/nghttp2/compile
```

Point `SUBSCALE_ATH79_SDK` and `SUBSCALE_MT7621_SDK` at their respective `staging_dir`
directories. `tools/dev` mounts them read-only. Run `tools/dev make check-target-ath79
check-target-mt7621` for just these rows. Each SDK is optional.

## Standalone OpenWrt packages feed

The firmware recipe above replaces the vendor package. For the public feed, build the
separate `subscale` package. It conflicts with `tailscale` because both own the same CLI,
service and configuration. Back up the router state before switching packages.

Run `python3 packaging/openwrt/feed.py OWNER/REPO build/feed` at the release commit.
Use the public GitHub repository name. The feed spells the firmware revision `+u1` as
`_p1` for apk compatibility, keeping the CLI version unchanged. The generator reads the committed
tree, writes the source archive and pins its SHA-256 in `build/feed/net/subscale/Makefile`.
Upload that exact archive to the corresponding GitHub release (for example,
`v1.104.7_p1`). GitHub's automatic source download can
have different bytes. Submit the generated `net/subscale/` directory, including
`files/`, to the packages feed. Replace the placeholder maintainer with your real name
and a reachable email address. The author and sign-off must match. OpenWrt does not accept
GitHub private email addresses.
Follow the [feed rules](https://github.com/openwrt/packages/blob/master/CONTRIBUTING.md)
for testing, personal sign-off and AI disclosure.

To test before publication, use the SDK steps above through dependency installation.
Copy `build/feed/net/subscale` into the SDK's `package/` and the archive into its `dl/`.
Enable `CONFIG_PACKAGE_subscale=m`, run `make defconfig` and
`make -j4 package/subscale/compile V=s`. Look for `subscale_*.ipk` under `bin/`.
The workflow builds IPKs on 24.10.7 for armv8 and big-endian MIPS and a
`subscale-*.apk` on 25.12.7 for armv8.

## Tiers

`PROFILE=eco|balanced|max` picks a resource tier: its features, peer limits, helper threads and
default run level. [TIERS.md](TIERS.md) lists what each keeps and measures. With no `PROFILE`,
make builds `max`, every feature, for size.

`TIER` presets the platform on top: `TIER=desktop` builds every feature for speed (`-O2`), with
the host's glibc, hardening, the systemd unit and the desktop bulk pipeline in both directions.
`TIER=router` is the balanced tier, and with another `PROFILE` adds the router's send pipeline.
The old `TIER=lite` is now `PROFILE=eco`.

A built daemon picks how hard it works at run time from the environment variable `UTS_LEVEL`.
`eco` stays on one thread. `balanced` starts helper threads only while bulk traffic saturates
the main one. `max` starts its helpers at the first bulk group, up to two on x86-64 and up to
the build limit on other architectures. It reserves one CPU for the main thread. Every level is
one thread when idle. Unset, the daemon runs at `eco` in the eco tier and
`balanced` otherwise; `make LEVEL=` changes that default.

## Switches

A switch on the command line or in the environment wins over the tier, and the tier wins over
the default. So `make PROFILE=eco MAX_PEERS=200` is the eco tier with 200 known peers.

Tier:

- `PROFILE=eco|balanced|max`: a resource tier ([TIERS.md](TIERS.md)); `router` and `full` are
  old names for balanced and max.
- `TIER=desktop|router`: the platform presets above.
- `LEVEL=eco|balanced|max`: the `UTS_LEVEL` the daemon runs at when the environment sets none.

Features:
- `KEEP=<tag>,...` builds these features even if the profile omits them. Include any omitted
  dependencies in `KEEP` too. A tag can appear in only one of `KEEP` and `OMIT`.
- `OMIT=<tag>,...`: also leave out these features. The tags are the reference's `ts_omit_*`
  names, listed in `tools/featuretags.txt`. Omitting a tag omits every tag that needs it.
- `SSH_EXTRAS=0` drops SFTP and agent, TCP and Unix socket forwarding while keeping Tailscale
  SSH. The balanced tier sets this by default. `SSH_EXTRAS=1` restores them when SSH is built.

Limits:

- `MAX_PEERS=n`: the most peers the netmap holds (default 1,024).
- `ACTIVE_PEERS=n`: the most peers with a live WireGuard session (default 256, or `MAX_PEERS`
  if lower). It may not exceed `MAX_PEERS`; make stops if it does.
- `DERP_REGIONS=n`: the most DERP regions connected at once (default 4, minimum 1).
- `CRYPTO_WORKERS=n`: the most helper threads for bulk traffic (default 3; 0 leaves the code
  out, as the eco tier does). `docs/parity/data-path.md` explains them.

Bulk pipeline, in the balanced and desktop tiers (`docs/parity/data-path.md`). A bigger queue
sends faster and holds more memory while a transfer runs; the memory goes back when it ends:

- `DATAPATH_PIPELINE=0`: leave the pipeline out; the main thread and `CRYPTO_WORKERS` do its work.
- `PIPE_TX_GROUP=n`: the most packets sealed and sent as one group (48 in balanced, 96 in
  desktop; minimum 8).
- `PIPE_TX_DEPTH=n`: the groups the send queue holds, a power of two, 2 or more (default
  8). The queue is `PIPE_TX_GROUP` x `PIPE_TX_DEPTH` packets of about 1.3 KiB: about 500 KiB in
  balanced.
- `PIPE_LANES=1|2`: the cipher threads per direction (1 in balanced, 2 in desktop).
- `PIPE_RX_DEPTH=n`: the 64 KiB trains the receive queue holds, a power of two, `PIPE_LANES` or
  more, or 0 to receive on the main thread (0 in balanced, 8 in desktop).

Optimisation and hardening:

- `OPT=size|speed`: `size`, the default, builds with `-Os`, except the checksum and packet
  splitting and merging loops, which cost about 1 KB more at `-O2`. `speed` builds everything with `-O2`,
  the default of `TIER=desktop`.
- `STATUS_WEB=0`: leave out `tailscale status --web`, as the eco and balanced tiers do.
- `HARDEN=yes`: stack protector, PIE and `_FORTIFY_SOURCE=3`, the default of `TIER=desktop`.
  `HARDEN=stack` is the stack protector and `_FORTIFY_SOURCE=3` without PIE, the max tier's
  default; a static PIE relocates its data at startup and dirties those pages. `HARDEN=` turns
  all three off, the eco and balanced default: the stack protector costs about 43 KB.
- `RELRO=yes`: full RELRO (`-z relro -z now`), the default in every tier. `RELRO=` turns it off.
- `WERROR=yes`: treat compiler warnings as errors.

Toolchain:

- `CC=<compiler>`: gcc or clang. A build with `CC` set gets its own build directory.
- `CPPFLAGS`, `CFLAGS`, `LDFLAGS`: added after the project's own flags, so they can override them.
  The loops `OPT=size` builds with `-O2` keep it.
- `CROSS_COMPILE=<prefix>`: a cross toolchain prefix; make runs `<prefix>gcc` and `<prefix>strip`.
- `SYSROOT=<dir>`: the target directory whose `usr/include` and `usr/lib` hold the libraries.
- `STRIP=<tool>`: the strip program, if not `<prefix>strip` or `strip`.

Install:

- `PREFIX=<dir>`: where `make install` puts files (default `/usr/local`).
- `DESTDIR=<dir>`: a staging root that `make install` writes under, for packaging.
- `SYSTEMD_UNIT=yes`: install the systemd unit (on by default only in the desktop tier).
- `SYSTEMD_UNIT_DIR=<dir>`: where the unit goes (default `$(PREFIX)/lib/systemd/system`).

Each combination of switches builds into its own directory under `build/`; make prints the
binary's path as it links. The one binary is both programs: run as `tailscale` it is the CLI,
under any other name the daemon.

## A custom build

This builds the balanced tier with Taildrop kept, at most 200 known peers and 64 active. To
cross-compile it, set `CROSS_COMPILE`, `SYSROOT` and the target CPU flags in `CFLAGS`.

```sh
make PROFILE=balanced KEEP=taildrop MAX_PEERS=200 ACTIVE_PEERS=64
```

An omitted feature behaves as the reference client built with the same `ts_omit_*` tags.

## What needs the dev container

Building and installing need only the packages above. The checks (`make quick`, `make check`),
the Go test harness and the size gate (`make size`) run in the Docker dev container: prefix them
with `tools/dev`, as in `tools/dev make check`. These targets choose their own build settings and
refuse `TIER` and `OPT`. The SmartOS router product build is `make TARGET=sos-aarch64`,
which needs the SmartOS SDK: set `SUBSCALE_SDK` to its `staging_dir` on the host. Without it,
`tools/dev` prints a note and the SDK builds and checks report SKIP.
