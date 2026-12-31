# Network diagnostics

Check whether the device can send UDP and which relay it prefers when UDP fails.

## Sub-features

`netcheck-report`, `fallback-relay`, `captive-portal`.

## How to get to it (user POV)

Use `tailscale netcheck` for the network report and `tailscale netcheck --format=json-lines`
for machine-readable results.

## Driving it with $GUIDE/drive

Run `tools/dev build/tsharness diff -scenario metrics-netcheck` as a
[reference comparison](README.md#reference-comparisons). Check the text report lists
UDP, IPv4, IPv6, nearest DERP and relay latency. In the hostname case expect UDP and
an address on 10.99.0.10. In the fallback cases expect UDP false, IPv4 true and
preferred DERP 1. The slow STUN case must still detect the captive portal.

## Gotchas

These addresses and relay numbers belong to the scenario. Compare the normalized
reports because elapsed time and allocated ports vary.
