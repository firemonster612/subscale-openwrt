# Tailscale SSH

Run a command on another node and check which failures reach the client.

## Sub-features

`remote-exit`, `disable-ssh`, `policy-denial`.

## How to get to it (user POV)

Enable `tailscale up --ssh` on the destination. Run
`tailscale ssh session-user@100.64.0.2 'echo batch8; exit 3'` on the client.
Use `tailscale set --ssh=false` to close access.

## Driving it with $GUIDE/drive

Use [reference comparisons](README.md#reference-comparisons) with test users and policy.

```sh
tools/dev build/tsharness diff -scenario ssh_cli
tools/dev build/tsharness diff -scenario ssh_reject
```

Both CLIs must return `batch8` and exit 3 in each direction. Disabling SSH must
give a refused connection and exit 255. In the rejection run, check the wrong-user
message names root and the explicit policy rejection says `policy says no`.

## Gotchas

The test deliberately uses a nonzero remote exit. A 255 alone cannot distinguish
a policy refusal from a broken connection. The eco build omits SSH.
