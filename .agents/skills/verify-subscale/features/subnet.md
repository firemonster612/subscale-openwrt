# Subnet routes

Reach a device behind a router and identify the peer carrying its traffic.

## Sub-features

`accept-routes`, `subnet-ping`, `probe-routers`.

## How to get to it (user POV)

Advertise and approve a subnet, then run `tailscale ping -c 1 10.123.0.1` on a client
before and after accepting routes. Inspect routers with `tailscale routecheck --probe --json`.

## Driving it with $GUIDE/drive

Run `tools/dev build/tsharness diff -scenario ping-subnet` as a
[reference comparison](README.md#reference-comparisons). The scenario supplies 100
approved routes and toggles route acceptance. Expect `no matching peer` before acceptance
and a pong from node1 afterwards. Check `kernel-ping-last-route` is true for 10.124.98.1
and the probe lists reachable routers.

## Gotchas

`tailscale whois 10.123.0.1` still reports `peer not found`. The subnet address belongs
to a device behind the router. Use max for routecheck.
