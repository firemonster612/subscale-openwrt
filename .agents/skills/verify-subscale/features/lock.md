# Tailnet Lock

Check the lock state and verify that a locally disabled node remains disconnected.

## Sub-features

`lock-status`, `lock-log`, `local-disable`.

## How to get to it (user POV)

Use `tailscale lock status --json` and `tailscale lock log` before and after initialization.
Check reachability again after a local disable and a daemon restart.

## Driving it with $GUIDE/drive

Run `tools/dev build/tsharness diff -scenario lock-cli` as a
[reference comparison](README.md#reference-comparisons). In the unlocked stage,
`Enabled` is false and the log exits 1. In the initialized stage it is true. After
local disable check both `local-disabled.node2.ping.node0` and
`local-disable.held-restart.node2.ping.node0` are false.

## Gotchas

Use the isolated scenario and max. A peer can still appear in the list while its
traffic is blocked. Check the ping outcome.
