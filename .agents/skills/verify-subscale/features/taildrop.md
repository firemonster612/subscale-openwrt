# Taildrop

Send a file to another device and retrieve it without overwriting an earlier transfer.

## Sub-features

`discover`, `transfer`, `conflicts`.

## How to get to it (user POV)

List devices with `tailscale file cp --targets`, send with
`tailscale file cp large.txt 100.64.0.2:` and retrieve with `tailscale file get --verbose downloads`.

## Driving it with $GUIDE/drive

Run `tools/dev build/tsharness diff -scenario taildrop` as a
[reference comparison](README.md#reference-comparisons). Check each receiver moved
one 3,400,000-byte file. Both `large-sha256` values must match the reference.
Check `conflict.txt` contains `first` and `conflict (1).txt` contains `second`.

## Gotchas

Use max. Both router profiles omit Taildrop. Check the receiver's files even if
the sender reported success.
