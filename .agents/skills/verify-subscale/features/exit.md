# Exit nodes

Route traffic through a peer, preserve local access and return to normal routing.

## Sub-features

`advertise`, `select`, `reconnect`, `allow-lan`, `clear`.

## How to get to it (user POV)

Advertise with `tailscale up --advertise-exit-node`, approve the routes in control,
then use `tailscale exit-node list` and `tailscale up --exit-node=node1` on the client.
Add `--exit-node-allow-lan-access` for local devices. Clear with
`--exit-node= --exit-node-allow-lan-access=false`, retaining other non-default flags.

## Driving it with $GUIDE/drive

Run `tools/dev build/tsharness diff -scenario exit-node` as a
[reference comparison](README.md#reference-comparisons). Find node1 at 100.64.0.2
first offered and then selected in the list. Check `kernel-ping-internet` and
`kernel-ping-internet-after-flap` are true. LAN access adds a throw route for
10.99.0.0/24 and `kernel-ping-lan-allowed` becomes true. After clearing, the tunnel
default route disappears and `kernel-ping-internet-none` is false.

## Gotchas

Only the exit node can reach the simulated internet address 198.51.100.1.
The scenario supplies route approval and link changes unavailable in the interactive lab.
