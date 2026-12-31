# Taildrive

Share a directory, verify permissions from a peer and stop sharing it.

## Sub-features

`share`, `read-only`, `unshare`.

## How to get to it (user POV)

Use `tailscale drive share NAME PATH`, inspect `tailscale drive list`, access the share
over WebDAV from a peer, then use `tailscale drive unshare NAME`.

## Driving it with $GUIDE/drive

Run `tools/dev build/tsharness diff -scenario drive` as a
[reference comparison](README.md#reference-comparisons). Check the initial missing
`drive:share` message, then the normalized name `z` after sharing as ` Z `.
A read-only peer must receive 403 for MOVE, LOCK and PROPPATCH. Removing `docs`
must take the last share count from one to zero.

## Gotchas

Use max and the scenario's disposable directories. This test changes policy and
exercises file operations from a second node.
