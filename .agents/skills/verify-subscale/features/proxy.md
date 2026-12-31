# Userspace proxy

Reach a peer through a SOCKS5 client when the device has no kernel TUN.

## Sub-features

`peer-connect`, `proxy-dns`, `proxy-exit`.

## How to get to it (user POV)

Start the daemon with `--tun=userspace-networking` and `--socks5-server`. Configure
the application to use that proxy and send hostnames through it.

## Driving it with $GUIDE/drive

Run `tools/dev build/tsharness diff -scenario us-socks5` as a
[reference comparison](README.md#reference-comparisons). Check `proxy-ok` for
node0 by both addresses, short name and node0.tail.test, and for external.test.
With the exit node enabled check `socks.exit.dns` is `proxy-ok`,
`exit.magicdns` is true and the UDP probe to 198.51.100.1 returns `udp-proxy`.

## Gotchas

Use max. The interactive lab uses the kernel TUN and cannot exercise this path.
