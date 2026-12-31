# Web client

Check that the web interface is available when enabled and serves the expected assets.

## Sub-features

`listener`, `assets`, `preference`.

## How to get to it (user POV)

Run `tailscale set --webclient=true` and open the reported address on port 5252.
Use `tailscale get webclient` to check the persistent preference.

## Driving it with $GUIDE/drive

Run `tools/dev build/tsharness diff -scenario web-client` as a
[reference comparison](README.md#reference-comparisons). Find the initial closed
listener, a listening port during `tailscale web`, and the restored false preference
after it stops. Check the explicit enable command reports the node address and port
5252 listens again. Compare the HTML, CSS, JS and font digests with the baseline for
plain and zstd requests.

## Gotchas

The port belongs to the isolated node. A listening socket alone cannot prove the
assets loaded or that a viewer has permission to manage the node.
