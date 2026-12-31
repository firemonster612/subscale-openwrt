# Join and see peers

Connect a device, identify the other devices and check whether disconnecting keeps the login.

## Sub-features

`join`, `peer-identity`, `resume`, `logout`, `reset`, `oauth-login`, `profile-switch`.

## How to get to it (user POV)

Use `tailscale up` to connect, `status`, `ip` and `whois` to inspect the network,
`down` to pause and `logout` to sign out. Use `up --reset` to clear unspecified
preferences and `up --auth-key` for unattended login.
List accounts with `tailscale switch --list` and change accounts with `tailscale switch NAME`.

## Driving it with $GUIDE/drive

Start with the three logins and Running check in [Launch](../SKILL.md#launch).

```sh
$GUIDE/drive rec $RUN peers cli node0 status
$GUIDE/drive rec $RUN connected cli node0 status --json
$GUIDE/drive rec $RUN self cli node0 ip -4
$GUIDE/drive rec $RUN peer cli node0 ip node1
$GUIDE/drive rec $RUN identity cli node0 whois 100.64.0.2
$GUIDE/drive rec $RUN pause cli node0 down
$GUIDE/drive rec $RUN paused cli node0 status
$GUIDE/drive rec $RUN resume cli node0 up
$GUIDE/drive rec $RUN resumed cli node0 status
$GUIDE/drive rec $RUN signout cli node0 logout
$GUIDE/drive rec $RUN signed-out cli node0 status --json
```

Check for three nodes and `Running`, self at 100.64.0.1 and node1 at 100.64.0.2.
The identity must name node1. Paused status exits 1 with `Tailscale is stopped.`
Resume restores the peer list. After logout expect `NeedsLogin` and null `TailscaleIPs`.

After stopping the lab, run the [comparisons](README.md#reference-comparisons):

```sh
tools/dev build/tsharness diff -scenario up-status
tools/dev build/tsharness diff -scenario prefs-flags
tools/dev build/tsharness diff -scenario up-oauth
tools/dev build/tsharness diff -scenario profiles
```

Check the successful local IP assertion and failing 192.0.2.1 assertion, the refusal
to discard non-default preferences without reset, and the missing-tag rejection for OAuth.

Check that switching to `missing` fails, switching to `alpha` succeeds and
`switch remove alpha` exits 0.

## Gotchas

Run the paused check separately if your shell exits on error. Use only the scenario's
fixture credentials. The recorder saves command arguments. Stop this lab after logout.
