# Subscale verification map

The map of Subscale's user-facing features, each with a recipe proven by a real run. Read the index, then drive from the matching feature file. `$GUIDE` is the guide's directory and `RUN` this run's name (see `../SKILL.md`). Run every command on the host from the checkout under test.

## Baseline state

- A lab started with `$GUIDE/drive start $RUN ours,ours,ref`: node0 and node1 run ours (CLI and daemon), node2 runs the reference.
- Every node logged in, in order, with `$GUIDE/drive up $RUN node<i>`. node0, node1 and node2 hold 100.64.0.1, .2 and .3, and LAN addresses 10.99.0.10, .11 and .12.
- `$GUIDE/drive doctor $RUN Running` prints `ok` for all three nodes.

## Driving conventions

- Each interactive recipe starts from the baseline state unless its preconditions say otherwise.
- CLI actions go through `$GUIDE/drive cli $RUN node<i> ...`. Programs that send traffic over the tunnel go through `$GUIDE/drive ns $RUN node<i> ...`.
- Record each proving command with `$GUIDE/drive rec $RUN <label> cli|ns node<i> ...`.
- A recipe that compares ours with the reference runs the same command from node2.
- A proof drives every entry point its feature file lists.

## Proof standards

- CLI proof is the command, stdout, stderr and exit code (`rec` writes all four).
- A change of state is confirmed from a second view: `status --json` before and after, the peer's side, or the daemon log in `lab/node<i>.log` after stop.
- Every run records the peak `RssAnon` and `VmHWM` of each of our daemons from `lab/rss.txt`, against the tier's ceilings in `AGENTS.md`.
- Evidence goes to `~/.cache/subscale-verify/$RUN/` and survives `$GUIDE/drive stop`.
- An unreachable entry point is reported with the command tried and the missing precondition.

## Feature file shape

An H1, one paragraph on what the user sees, then four H2s in this order:

1. `Sub-features`: short IDs, one line each.
2. `How to get to it (user POV)`: every entry point a user has.
3. `Driving it with $GUIDE/drive`: preconditions, then each user action paired with its exact command and the observable result that proves it.
4. `Gotchas`: traps that waste or invalidate a run.

Implementation details stay out. The map names user paths, stable handles, required state, commands and observable proof.

## Reference comparisons

For flows that need special policy, DNS, routes or userspace networking, build as in
[Launch](../SKILL.md#launch) and run the listed scenarios from the checkout root without
starting a lab. Each creates its own nodes and cleans them up. Run one `tools/dev` at a
time in this checkout. On exit it hands root-owned files back to you, which can change
ownership of a concurrent scenario's SSH configuration.

Require exit 0 and `PASS: transcripts identical`. In the printed artifacts directory,
replace the container prefix `/work/` with the checkout root. Check the user-visible results
below in `variant/transcript.txt`, compare with `baseline/transcript.txt` and record peaks
from `variant/rss.txt`. Save those files and the command output under
`~/.cache/subscale-verify/$RUN/<scenario>/` before cleaning the checkout cache.
On failure read the failing side's `worker.log` first.

## Features

- [Reach a peer](reach-a-peer.md): `tailscale ping` in its four modes, ordinary traffic over the TUN, and the path `status` reports, from ours and from the reference.
- [Join and see peers](join.md) covers login, address and identity lookup, disconnect, resume and logout.
- [MagicDNS](dns.md) covers resolver settings, lookups and missing names.
- [Tailscale SSH](ssh.md) covers remote commands, policy rejection and disabling access.
- [Exit nodes](exit.md) covers selection, LAN access, reconnect and removal.
- [Taildrop](taildrop.md) covers file transfers, integrity and duplicate names.
- [Serve and Funnel](serve.md) covers paths, redirects, identity forwarding and public access.
- [Web client](web.md) covers access, assets and preference restoration.
- [Userspace proxy](proxy.md) covers SOCKS5 traffic and DNS with and without an exit node.
- [Subnet routes](subnet.md) covers route acceptance and reachability behind a router.
- [Taildrive](drive.md) covers shares and read-only access.
- [Tailnet Lock](lock.md) covers lock state and local disable.
- [Network diagnostics](netcheck.md) covers UDP, captive portals and relay fallback.

The [parity index](../../../../docs/PARITY.md) maps additional commands and endpoints
to scenarios, oracle checks and units. For a scenario, use the reference comparison
above with its name from `tools/dev build/tsharness list`. Some advanced paths, including
relay configuration and app connectors, still lack standalone recipes.
