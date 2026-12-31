# Reach a peer

A user on one node checks that another node answers and how traffic gets there. `tailscale ping` reports each reply with the path it took, and ordinary traffic to the peer's 100.64.0.x address arrives through the TUN. Afterwards `tailscale status` shows the peer as active on a direct path.

## Sub-features

- `ping-disco` replies over the WireGuard path (the default mode) to a peer named by hostname or tailnet IP.
- `ping-tsmp` replies through the peer's TSMP stack, with its PeerAPI port.
- `ping-icmp` replies to an ICMP echo through the tunnel.
- `ping-peerapi` reaches the peer's PeerAPI HTTP server.
- `ping-unknown` refuses an address no peer holds.
- `tun-traffic` carries an ordinary program's packets to the peer.
- `status-path` shows the peer as `active; direct <LAN ip:port>` once traffic has flowed.

## How to get to it (user POV)

- Run `tailscale ping <hostname|100.x address>`, with `--tsmp`, `--icmp` or `--peerapi` for the other modes, `-c N` for a count and `--until-direct=false` to keep pinging once the path is direct.
- Send any traffic to the peer's tailnet address: `ping 100.64.0.2` from the node's shell.
- Run `tailscale status` or `tailscale status --json` to see the path.

## Driving it with $GUIDE/drive

Preconditions:

- Baseline state (see README), with `$GUIDE/drive doctor $RUN Running` passing.
- `EV=~/.cache/subscale-verify/$RUN`.

- **State before.** Save node0's view. Run `$GUIDE/drive cli $RUN node0 status --json > $EV/status-node0-before.json` and `jq '.Peer[] | {HostName, CurAddr, Active}' $EV/status-node0-before.json`. Two peers, `node1` and `node2`.
- **Ours to ours, by name.** Run `$GUIDE/drive rec $RUN ping-0-1 cli node0 ping --until-direct=false -c 3 node1`. Exit 0 and three lines `pong from node1 (100.64.0.2) via 10.99.0.11:<port> in <time>`.
- **Ours to the reference, by IP.** Run `$GUIDE/drive rec $RUN ping-0-2 cli node0 ping --until-direct=false -c 3 100.64.0.3`. Exit 0 and three lines `pong from node2 (100.64.0.3) via 10.99.0.12:<port> in <time>`.
- **The reference to ours.** Run `$GUIDE/drive rec $RUN ping-2-0 cli node2 ping --until-direct=false -c 3 node0`. Exit 0 and three lines `pong from node0 (100.64.0.1) via 10.99.0.10:<port> in <time>`.
- **TSMP.** Run `$GUIDE/drive rec $RUN ping-tsmp-0-2 cli node0 ping --tsmp -c 1 node2` and `$GUIDE/drive rec $RUN ping-tsmp-2-0 cli node2 ping --tsmp -c 1 node0`. Each exits 0 with `pong from <peer> (<ip>, <peerapi port>) via TSMP in <time>`.
- **ICMP.** Run `$GUIDE/drive rec $RUN ping-icmp-0-2 cli node0 ping --icmp -c 1 node2`. Exit 0 with `pong from node2 (100.64.0.3) via ICMP in <time>`.
- **PeerAPI.** Run `$GUIDE/drive rec $RUN ping-peerapi-0-2 cli node0 ping --peerapi -c 1 node2` and `$GUIDE/drive rec $RUN ping-peerapi-2-0 cli node2 ping --peerapi -c 1 node0`. Each exits 0 with `hit peerapi of <ip> (<peer>) at http://<ip>:<port> in <time>`, the port the TSMP pong named.
- **Unknown peer.** Run `$GUIDE/drive rec $RUN ping-unknown-0 cli node0 ping -c 1 100.64.0.99` and `$GUIDE/drive rec $RUN ping-unknown-2 cli node2 ping -c 1 100.64.0.99`. Both exit 1 with `no matching peer` on stderr and nothing on stdout.
- **Traffic through the TUN.** Run `$GUIDE/drive rec $RUN tun-0-1 ns node0 ping -c 3 -W 2 100.64.0.2`, `$GUIDE/drive rec $RUN tun-0-2 ns node0 ping -c 3 -W 2 100.64.0.3` and `$GUIDE/drive rec $RUN tun-2-1 ns node2 ping -c 3 -W 2 100.64.0.2`. Each exits 0 with `3 packets transmitted, 3 received, 0% packet loss`.
- **Path in status.** Run `$GUIDE/drive rec $RUN status-0 cli node0 status`. The node1 and node2 rows end in `active; direct 10.99.0.11:<port>` and `active; direct 10.99.0.12:<port>`. Then `$GUIDE/drive cli $RUN node0 status --json > $EV/status-node0-after.json` and the same `jq` as before: both peers have `Active: true` and a `CurAddr` of `10.99.0.1x:<port>`, where the before file had `CurAddr` empty and `Active: false`.
- **Compare with the reference.** Run the Compare snippet from `../SKILL.md` (node0 and node2 pinging node1). It prints `SAME`.

## Gotchas

- Without `--until-direct=false`, ping stops at the first direct pong, so `-c 3` prints one line.
- The lab gives every pair a direct path. A DERP-only path needs a blocked pair, which only the `ping2-derp` scenario sets up: `tools/dev build/tsharness diff -scenario ping2-derp -impls ours,ref`.
- Right after `up`, under heavy load, a first pong can come `via DERP(...)` before the direct path is found. Ping again; the path settles within a few seconds.
- Pass `-W 2` to kernel ping so a lost reply fails the step in seconds instead of hanging the transcript.
