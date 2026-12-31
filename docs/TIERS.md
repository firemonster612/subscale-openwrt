# Resource tiers

`make PROFILE=eco|balanced|max` builds one of three presets. A tier fixes the feature tags
(`tools/profiles.txt`), the table bounds and helper threads (the `Makefile`), and the
`UTS_LEVEL` the daemon runs at when the environment sets none. Any switch you give still wins:
`make PROFILE=eco MAX_PEERS=128` is eco with 128 known peers. `router` and `full` are the old
names of `balanced` and `max` and still work.

Every feature a tier keeps behaves exactly like the reference built with the same `ts_omit_*`
tags; `make check` compares each tier with such a reference build (`check-omit-eco`,
`check-omit-balanced`). Table bounds limit how many peers, sessions and DERP regions a daemon
holds, not how it behaves within them.

The reference built with eco's tags fails two of its own scenarios: as a subnet router it does
not forward to the 100th advertised route (`ping-subnet`), and as an exit node it does not
recover after a WAN flap (`exit-node`). Eco passes both, so `make eco-memory` runs them on eco
nodes alone, under eco's memory ceilings, instead of comparing them with that reference.

| | eco | balanced | max |
| --- | --- | --- | --- |
| Device | The smallest useful Linux device: 64 MiB of RAM, 8 MiB of flash, one core | Home and travel routers: 128 MiB or more, a few cores | Desktops, servers, large routers |
| Features | Auth-key login, WireGuard, DERP, disco and STUN NAT traversal, MagicDNS, subnet routes and exit nodes (offered and used), nftables firewall | Eco's, plus Tailscale SSH without SFTP or forwarding (`SSH_EXTRAS=0`), UPnP/NAT-PMP/PCP port mapping, health warnings, captive portal detection, iptables, peer relay client, user metrics, Wake-on-LAN | Every feature |
| Left out | Everything else, SSH (43 KB), health (21 KB), port mapping (19 KB) and iptables (9 KB) the largest | Userspace networking and what needs it (Serve, Funnel, web client, proxies), Taildrop, Taildrive, tailnet lock, log uploads, c2n, relay server, netmap cache, app connectors, conn25, EC2 metadata, outbound HTTP proxies and the desktop features (`tools/profiles.txt`) | Nothing |
| Known / active peers | 64 / 8 | 1,024 / 256 | 1,024 / 256 |
| DERP regions connected at once | 2 | 4 | 4 |
| Helper threads (`CRYPTO_WORKERS`) | none, compiled out | up to 2 | up to 3 |
| Send pipeline | none | 1 cipher lane and a sender, groups of 48 packets, 8 deep | none (the desktop tier adds its own, and the OpenWrt package balanced's) |
| Default `UTS_LEVEL` | eco | balanced | balanced |
| `tailscale status --web` | no | no | yes |
| Hardening (`docs/BUILDING.md`) | full RELRO | full RELRO | full RELRO, stack protector, `_FORTIFY_SOURCE` (`HARDEN=stack`) |
| SmartOS stripped size | 520,920 bytes, gated at `ECO_CEILING` | 644,136 bytes, gated at `ROUTER_CEILING` | 1,780,232 bytes, no ceiling |
| Peak `RssAnon` / `VmHWM` ceiling | 2 / 6 MiB | 3 / 8 MiB | 3 / 10 MiB |
| Measured peak `RssAnon` / `VmHWM` | 1,256 / 3,668 KiB | 1,864 / 4,816 KiB | everyday budget 1,624 KiB `RssAnon` |

Sizes are aarch64 SmartOS stripped bytes, excluding shared libraries. The memory ceilings apply
to every scenario the harness runs on the tier's x86_64-musl static build, where `VmHWM`
includes OpenSSL's code; on a router that code is shared. Eco's peak is the highest over its
login, ping, subnet, exit node and DNS scenarios; balanced's is the sender's in
`make router-memory`'s everyday run with a 1 GiB transfer, about 500 KiB of it the send queue.

## Why these choices

- **Eco keeps exit nodes both ways.** Offering an exit node needs the PeerAPI server and using
  one the PeerAPI client; together they cost under 20 KB, and one binary then serves both ends.
- **Eco keeps two DERP slots, not one.** With one slot the home region holds it and a peer homed
  elsewhere is unreachable without a direct path. A second slot rotates between the other
  regions (`docs/parity/peers.md`, "DERP region connections").
- **64 known peers.** A 100-route subnet router's map update fits beside the current map at 64
  peers; at 16 it did not. Below 64 the saving is a few KiB.
- **Balanced queues 8 groups of 48 packets.** On the SmartOS router (four Cortex-A73 at 1.5 GHz)
  that sends 139 MiB/s where 4 groups of 12 sent 83, for about 450 KiB more `RssAnon` while a
  transfer runs. A second cipher lane made it slower. `PIPE_TX_GROUP=12 PIPE_TX_DEPTH=4` gives the
  memory back on a smaller device (`docs/BUILDING.md`).
- **Max runs at `balanced` by default.** At `UTS_LEVEL=max`, the `netlog` scenario's records
  miss a DERP packet the reference counts, so the faithful build keeps the level that matches.
- **The 64 KiB batch buffers** (magicsock's UDP train and the TUN buffer) stay the same in every
  tier. Smaller ones would drop the kernel's large offload frames; shrinking them needs the TUN
  offloads turned off in the same tier.

## Changing a tier

Feature tags go in `tools/profiles.txt` with the reason. Table bounds, threads and the default
level are the `ifeq ($(PROFILE),...)` block in the `Makefile`. A change that moves a tier's size
updates its row in `tools/checks/budget.txt`; one that moves memory updates the everyday budget
(`tools/checks/memory-everyday-<tier>.txt`). Ceilings change only with the owner.

## Out of scope

Microcontrollers without an MMU or Linux (ESP32-class) cannot run this codebase: it relies on
processes, `epoll`, a TUN device and OpenSSL. A port there would be a separate project built on a
different network stack and crypto library.
