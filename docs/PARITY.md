# Parity with Tailscale v1.104.7

This file is an index. Each feature has a file under `docs/parity/`, listed below, that gives
the status of its commands and endpoints, every deliberate difference from the reference, the
bounds the reference does not have, and the scenario, oracle op or unit test that proves the
behaviour. A new deliberate difference goes into its feature's file. Measurements of a single
change belong in its commit message, not here.

Reference: Tailscale v1.104.7 at `/src/tailscale`, built by `tools/Dockerfile` with plain
`go build` (no `ts_omit_*` tags), so every default feature is present. The command tree in
`parity/cli.md` comes from `/opt/ref/tailscale --json-docs` (visible commands) plus `--help`
probes for hidden ones, on x86_64 Linux. LocalAPI comes from `handler` and every `Register(`
call in `ipn/localapi` and `feature/*`, all linked into the default `tailscaled`.

Statuses: `have` (implemented, flags and output match), `partial` (implemented, gaps named),
`missing` (not implemented), `n/a` (see the row for the supported platform or runtime).
Sizes: S (a few flags, one call), M (several calls or real daemon plumbing), L (big flow).
Counting rule: one row per runnable command; parent commands that only print usage are not
counted. "Perm" is the check inside the handler: R = `PermitRead`, W = `PermitWrite`,
none = any uid that can reach the socket.

See the [roadmap](ROADMAP.md) for work in progress and remaining features.

- [parity/cli.md](parity/cli.md). CLI commands with their status, flags and gaps, `debug`
  included, and the CLI frame and catalogue.
- [parity/localapi.md](parity/localapi.md). LocalAPI endpoints with their status and permission,
  the `debug?action=` actions, and the identity and information endpoints.
- [parity/prefs.md](parity/prefs.md). Preferences (`set`, `get`, `up`), profiles, daemon
  lifecycle, the config file and Linux policy.
- [parity/dns.md](parity/dns.md). Exit node selection, MagicDNS and OS DNS configuration, and
  Quad100 over TCP.
- [parity/diagnostics.md](parity/diagnostics.md). Metrics, netcheck reports and probes, port
  mapping (`debug-portmap`, UPnP, NAT-PMP, PCP), bugreport and the debug commands.
- [parity/peers.md](parity/peers.md). The control client's network map cache and map response
  deltas, and the peer bounds: active peers, endpoints, DERP region connections, netcheck
  rounds, WireGuard handshake load, staged packets and replay window.
- [parity/keys.md](parity/keys.md). WireGuard, magicsock and DERP after a profile switch, TSMP
  disco keys, and the control client's node key login and rotation.
- [parity/data-path.md](parity/data-path.md). The data path: magicsock's UDP batching, TUN
  offload, and netstack (lwIP heap, TIME_WAIT, UDP buffers, SOCKS5), with measurements, and
  what the HTTP proxy rewrites.
- [parity/outbound-proxy.md](parity/outbound-proxy.md). Environment proxy selection, HTTP
  forwarding, and CONNECT for control and DERP.
- [parity/tls.md](parity/tls.md). TLS verification and handshake differences, DERP certificate
  pins included.
- [parity/peerapi.md](parity/peerapi.md). PeerAPI, its connection slots and routes, exit DNS, and
  Taildrop.
- [parity/ssh.md](parity/ssh.md). Tailscale SSH: host keys, policy, transport, sessions, check
  mode, `tailscale ssh` and `nc`, SSH without netstack, and router omission of SFTP and forwarding.
- [parity/serve.md](parity/serve.md). Serve and Funnel, and ACME certificates and their renewal.
- [parity/drive.md](parity/drive.md). Taildrive share management, WebDAV child supervision, and remote shares on Quad100.
- [parity/app-connectors.md](parity/app-connectors.md). App connector routes and conn25 state.
- [parity/c2n.md](parity/c2n.md). The control client's PingRequests and c2n handlers.
- [parity/tailnet-lock.md](parity/tailnet-lock.md). Tailnet Lock: authority, sync and peer
  filtering, commands and endpoints, disablement, wrapped auth keys, deeplinks and storage.
- [parity/logtail.md](parity/logtail.md). Logging and log uploads, logtap, `debug daemon-logs`,
  bugreport and doctor.
- [parity/relay.md](parity/relay.md). Peer relay: the disco and Geneve codecs, the server, and
  magicsock's relay client.
- [parity/router.md](parity/router.md). The router firmware contract, `tailscaled --cleanup` and
  startup cleanup, and version stamping.
