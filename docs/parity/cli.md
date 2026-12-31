# 1. CLI commands

Columns: command, status, size, flags, LocalAPI endpoints called, output (text, json, stream),
note. Flag lists show only what is not obvious from the name; `have n/m` counts ours.

## 1.1 Core

| command | st | sz | flags | LocalAPI | out | note |
| --- | --- | --- | --- | --- | --- | --- |
| up | have | L | 30 Linux flags including hidden host-routes | status(peers=false) prefs check-prefs start login-interactive watch-ipn-bus check-ip-forwarding check-udp-gro-forwarding | text, json, stream | [OAuth and workload identity](prefs.md#oauth-and-workload-identity) |
| down | have | S | reason accept-risk | status prefs(PATCH) | text | |
| logout | have | S | reason | logout | text | removes the current login; other saved profiles remain |
| set | have | M | all 24 Linux flags, including hidden remote-config and sync; no unattended on Linux | status prefs check-prefs prefs(PATCH) | text | unsupported feature prefs are stored; see [Prefs](prefs.md#prefs-set-get-and-up) |
| get | have | S | json set-flags | prefs status | text, json | present in pinned 1.104.7; all, single-value, hidden settings, JSON and set-flags output |
| login | have | M | up's set minus json, reset, force-reauth, timeout, plus nickname | profiles/ then the `up` flow | text, stream | [OAuth and workload identity](prefs.md#oauth-and-workload-identity) |
| switch | have | M | json list | profiles/ profiles/current status(peers=false) | text, json | ID, tailnet, nickname and display-name matching |
| switch remove | have | S | | profiles/ | text | current account is retained, as in the reference CLI |
| status | have | M | 8 of 8 | status | text, json, HTML | `--json` takes precedence over `--web`; the router build omits `--web` and `--listen` ([Router](router.md)) |
| ip | have | S | 1 4 6 assert | status services | text | a peer argument is an IP, a peer's or this node's name, or a DNS name; its node's IPs, else those of the Service with that address |
| ping | have | M | 8 of 8 | status ping | text | `--peerapi` path relies on engine ping type "peerapi", PeerAPI server is available; the CLI peerapi ping remains separate |
| wait | have | S | timeout | status(peers=false) watch-ipn-bus | text | |
| version | have | S | daemon json track upstream | status(peers=false) | text, json | `--upstream` fetches from the internet |
| whois | have | S | json proto | whois | text, json | |
| whoami | have | S | json | status(peers=false) whois | text, json | |
| licenses | have | S | | | text | static text |
| completion bash/zsh/fish/powershell | have | M | descs flags | | text | Added by `ffcomplete.Inject`. The hidden `__complete` callback uses the same command and flag catalogue as help |

`status --web` binds a TCP listener and fetches fresh peer status for each `/`
request. `status-web` compares the HTML and HTTP status, type and length, including
HEAD, a query on `/`, and a missing path. The C listener serves one request per
connection with a 64 KiB request limit and five-second socket I/O timeouts.
`webbrowser` controls the Linux `xdg-open` hook. The full build has the page; the router build
omits it ([Router](router.md)).

## 1.2 Network, DNS, exit node, diagnostics

| command | st | sz | flags | LocalAPI | out | note |
| --- | --- | --- | --- | --- | --- | --- |
| netcheck | partial | M | bind-address bind-port every format verbose | derpmap | text, json, stream(--every) | the reference's STUN probe plan (nodes, tries, delays, hostname-only nodes) in the CLI and daemon, port mapping, HTTPS, ICMP and captive portal; some verbose logs still differ, see [Netcheck rounds](peers.md#netcheck-rounds) |
| nc | have | M | | status dial (ts-dial upgrade) | stream | bounded TCP stream, bidirectional backpressure and Dial-Self. The LocalAPI also relays UDP and uses netstack for both transports in userspace mode |
| dns status | have | M | all json | dns-config dns-osconfig prefs status | text, json | Linux manager coverage in [DNS](dns.md#linux-dns-managers) |
| dns query | have | M | json | dns-query | text, json | [DNS wire and output bounds](dns.md#dns-query) |
| metrics print | have | S | | usermetrics | text | |
| metrics write | have | S | | usermetrics | text | writes a file |
| exit-node list | have | M | filter | status prefs | text | country/city grouping, Any rows, priority and selected-node retention |
| exit-node suggest | have | M | force-probe (hidden) | suggest-exit-node | text | recent DERP latency, location priority, sticky random choice and traffic steering |
| service list | have | S | json | services status | text, json | |
| routecheck | have | L | format json probe | routecheck | text, json, json-line | Hidden. Reports prefixes with multiple reachable routers. See [Routecheck](dns.md#routecheck). |
| id-token | have | S | | id-token | text | hidden. Control round trip |
| bugreport | have | M | diagnose record | bugreport | text | markers, upload, doctor and recording with magicsock logs |
| syspolicy list | have | S | json | policy/ | text, json | |
| syspolicy reload | have | S | json | policy/ (POST) | text, json | |
| update | n/a | S | dry-run track version yes | none | text | Resolves the target version and checks it like the Linux tarball updater. Installation is disabled so an update cannot replace this binary. |

## 1.3 Configure and host integration

| command | st | sz | flags | LocalAPI | out | note |
| --- | --- | --- | --- | --- | --- | --- |
| configure kubeconfig | have | M | http | status dns-config | text | writes `KUBECONFIG` or `~/.kube/config` for a peer or reachable MagicDNS service. Deliberate bounds are 1 MiB input and 2 MiB output. The parser also caps nesting, node count, and alias expansion. |
| configure systray | n/a | S | enable-startup | none | text | Tray display requires a desktop. The command installs the reference's systemd user service or freedesktop autostart files with the local CLI path. |
| systray | n/a | S | theme | none | text | A desktop is required for the icon. Without D-Bus, the tray logs the error, waits for a signal and exits 1 when the IPN watch is canceled, as in `cli-headless`. |
| configure flash-appliance | n/a | S | add-ssh-authorized-keys disk gaf track variant yes | none | text | Linux disk preflight matches when no device is available. Writing an appliance disk is outside the client. |
| configure pve-appliance | n/a | S | 12 flags | none | text | Refuses without a Proxmox VE host. |
| configure jetkvm | n/a | S | | none | text | The ARM-only command is absent on x86_64 and aarch64. |

Not present on a plain Linux build: `configure synology`, `configure synology-cert`,
`configure-host` (Synology distro check at run time), `exit-node connect|disconnect`,
`configure sysext|mac-vpn` (darwin).

## 1.4 Features

| command | st | sz | needs | LocalAPI | note |
| --- | --- | --- | --- | --- | --- |
| serve | partial | L | serve | serve-config query-feature | node and VIP TCP/HTTP/HTTPS handlers, foreground sessions and interactive enablement; HTTP/2 to HTTPS backends remains |
| serve status, reset, drain, clear, advertise | have | M | serve | serve-config | node and service status, config and advertisement preferences |
| serve get-config, set-config | have | M | serve | serve-config | declarative HuJSON and legacy JSON; see [Serve and Funnel CLI](serve.md#cli) |
| funnel | have | L | serve, cert | serve-config query-feature | capability-enabled CLI edits, foreground and interactive enablement |
| funnel status, funnel reset | have | S | serve | serve-config | text/JSON and reset |
| cert | have | M | ACME | cert/ set-dns cert-domains status | see [ACME and cert](serve.md#acme-and-cert) |
| web | partial | L | web client | status, prefs, profiles, watch-ipn-bus | Linux HTTP, TLS and CGI login and readonly clients. The `web-client` scenario checks the CLI, assets, login API and daemon listener. See [Web client](#web-client). |
| ssh | have | M | | prefs status, runs system ssh and `tailscale nc` | Linux wrapper, advertised known_hosts, MagicDNS host resolution and exact argv; see [Tailscale SSH](ssh.md#tailscale-ssh) |
| file cp, file get | have | L | name, verbose, targets, update-interval, wait, loop, conflict | status file-targets file-put/ files/ watch-ipn-bus | text, stream | stdin naming, target eligibility, terminal progress, warnings, inbox errors and interrupted-send recovery. Inbox, file targets and status are decoded incrementally. See [Taildrop](peerapi.md#taildrop). |
| lock, lock status, lock log | have | M | tailnet lock | tka/status tka/log | text, `--json` schema 1, `--limit`, log colour on a terminal; see [Tailnet Lock](tailnet-lock.md#tailnet-lock) |
| lock init, add, remove, sign, local-disable | have | L | tailnet lock | tka/* | see [Tailnet Lock](tailnet-lock.md#tailnet-lock) |
| lock disable, disablement-kdf | have | M | tailnet lock | tka/disable | see [Tailnet Lock](tailnet-lock.md#tailnet-lock) |
| lock revoke-keys, tskey-wrap, sign with an auth key | have | M | tailnet lock | tka/* | see [Tailnet Lock](tailnet-lock.md#tailnet-lock) |
| drive share, rename, unshare, list | have | M | | drive/shares | text | [Taildrive share management](drive.md#share-management) |
| appc-routes | have | S | app connector | appc-route-info prefs | flags all map n, scenario appc |

## 1.5 `debug` (hidden)

`debug` itself takes `--cpu-profile --mem-profile --profile-seconds` (Go pprof) and
`--file` (Taildrop waiting files). Rows after it are subcommands. Many go through
[`debug?action=` (section 3)](localapi.md#3-debugaction-actions-post-w).

| command | st | sz | LocalAPI | note |
| --- | --- | --- | --- | --- |
| debug --file | have | S | files/ | Taildrop inbox list, download and delete. |
| debug pprof flags | n/a | S | pprof | The native daemon returns the reference's unavailable-platform response. |
| derp-map | have | S | derpmap | |
| component-logs | have | S | component-debug-logging | flag for, defaults to one hour |
| daemon-goroutines | n/a | S | goroutines | The native process has no goroutine stacks. The CLI prints the daemon's 501. |
| daemon-logs | have | M | logtap | see [Logtail](logtail.md#logtail) |
| daemon-bus-events | n/a | S | debug-bus-events | The native daemon has no Go event bus. The CLI reports 204 No Content. |
| daemon-bus-graph | n/a | S | debug-bus-graph | The native daemon returns the reference's missing-bus response. |
| daemon-bus-queues | n/a | S | debug-bus-queues | The native daemon returns the reference's missing-bus response. |
| metrics | partial | S | metrics | `--watch` matches (metrics-watch). The one-node scrape has 295 of 329 reference client series before uploads. [Coverage and gaps](diagnostics.md#metrics-netcheck-and-bugreport) |
| env | have | S | none | CLI-local |
| stat | have | S | none | CLI-local |
| hostinfo | n/a | S | none | Prints the headless Linux Hostinfo JSON and omits Go runtime fields. |
| local-creds | have | S | status | prints socket path |
| localapi | have | S | any (DoLocalRequest) | generic proxy |
| restun, rebind, rotate-disco-key | have | S | debug?action | 3 rows |
| derp-set-on-demand, derp-unset-on-demand | have | S | debug?action | 2 rows |
| break-tcp-conns, break-derp-conns, pick-new-derp | have | S | debug?action | 3 rows |
| force-prefer-derp, force-netmap-update | have | S | debug?action | 2 rows |
| reload-config | have | M | reload-config | lifecycle/config backend implemented |
| control-knobs | have | S | debug?action | |
| prefs | have | S | prefs | flag pretty |
| watch-ipn | have | S | watch-ipn-bus | 13 flags, initial snapshots and [live notifications](diagnostics.md#ipn-notifications) |
| netmap | have | S | debug?action | |
| via | have | S | none | CLI-local CIDR math |
| ts2021 | n/a | S | none | Flag validation matches. The standalone Go proxy, ACE and dial-plan diagnostic is unavailable. |
| set-expire | have | S | set-expiry-sooner | |
| dev-store-set | have | S | dev-set-state-store | |
| derp | partial | M | debug-derp-region | live probes and tested DNS/TLS failures; remaining error details under [Debug commands and diagnostics](diagnostics.md#debug-commands-and-diagnostics) |
| capture | have | M | debug-capture | `-o` for a file or stdout; see [Packet capture](diagnostics.md#packet-capture) |
| portmap | have | M | debug-portmap | PMP, PCP, UPnP, HTTP tracing, option errors and overlapping requests compared in `debug-portmap` |
| peer-endpoint-changes | have | S | debug-peer-endpoint-changes status | |
| dial-types | have | M | debug-dial-types status | |
| resolve | have | M | none | CLI-local `LookupIP`; avoid getaddrinfo, use our resolver |
| go-buildinfo | n/a | S | none | The native executable takes the reference's `no Go build info` error path. |
| peer-relay-servers | have | S | debug?action | [Relay candidates](relay.md#client) |
| peer-relay-sessions | have | S | debug-peer-relay-sessions | see [Peer relay](relay.md#peer-relay) |
| test-risk | have | S | none | accept-risk list and interactive confirmation |
| statedir | have | S | debug?action | |
| clear-netmap-cache | have | S | debug?action | clears the saved caches for all profiles |

- Synology and macOS commands appear in `cli.go` but not on a Linux build. Do not port them.
- Unverified: the `serve` subcommand set (taken from `--json-docs`, legacy `serve` path not
  examined).

# CLI frame and catalogue

The committed `docs/cli-reference.json` exports all 128 Linux command nodes,
including hidden commands, and 268 flags from the pinned ffcli tree. Command and
flag records share one string pool. Build-time generation uses Python and libzstd;
the product build needs neither Go nor `/opt/ref`. `tools/dev make cli-docs-check`
re-exports the tree and captures fixed outputs to reject stale committed data.
`tools/dev python3 tools/cli-docs.py --refresh` updates it deliberately.

Help and JSON docs render from the same metadata. Completion uses the reference's
four separate shell templates, with shared boolean substitutions; cobra's source
has no common per-shell template. The fixed outputs and help strings share one
level-22 zstd stream with a 32768-byte window. Strings are streamed or skipped,
never retained as a whole catalogue. Command and flag lookup uses cold read-only
data, so ordinary parsing does not touch decoder storage. The CLI module owns
32768 history bytes, 32768 block bytes, and a 9416-byte decoder state, all untouched
in daemon execution. Small caller-owned render buffers do not retain the stream.

Commands that are not implemented return exit 1 and exactly
`tailscale <command path>: not implemented in Subscale\n` after valid flags;
their `--help` and `-h` remain identical to the reference.

The `cli-completion` scenario compares callback output and exit status across
every command and flag, with additional cases for a live peer advertising exit
routes and a saved profile. The callback queries status and profiles through LocalAPI. Peer names
follow LocalAPI response order, since the reference iterates an unordered Go map.

Completion validates the supplied `serve --service` and `serve --accept-app-caps`
values when they precede the word being completed. Direct Serve commands parse
these flags as strings and validate them during command execution. Background
boolean flags use their custom setter's validation and error text.

`version --upstream` fetches the Linux package manifest over verified HTTPS using
the shared resolver and TLS implementation. Successful upstream output, JSON,
track selection and the observed 404 error match the reference. Transport error
wording, proxy environment variables, redirects and non-ASCII track escaping are
not identical to Go's HTTP client; the command reports those failures with a
nonzero exit. The deterministic scenario covers daemon and local version forms;
live upstream comparisons are checked separately because releases can change.

The `cli-docs` scenario preserves exact CLI bytes, including
all help, JSON docs, scripts, licenses, versions and usage errors, without the
usual transcript normalizer. Root permissions and HEAD also join their existing
LocalAPI scenarios.

## Certificate demo

The certificate demo fetches certificates from LocalAPI using the TLS server
name, serves the demo page, and expands bare node names in GET redirects. It
serves one HTTP/1.x request per connection. The reference also negotiates HTTP/2
and supports persistent HTTP/1.1 connections.

## Web client

`tailscale web` defaults to `localhost:8088`. It starts the daemon's port 5252 client
when needed, and Ctrl-C clears the preference if this command set it. The readonly
mode leaves the daemon preference alone. CGI retains the daemon preference on exit
and enforces the configured URL prefix. TLS uses `TLS_CRT_PEM` and `TLS_KEY_PEM`.

The CLI serves the pinned frontend bundle. Its TLS listener supports HTTP/1 only
and closes each connection after the reply. The daemon's HTTP/2 adapter depends on
Serve's event loop, connection pools and request routing. The CLI serves requests
in separate processes and can be built with Serve omitted.
It bounds active clients, headers, request bodies and login waits. The login
listener exposes the local login API and resolves tailnet viewers through LocalAPI
WhoIs. The CLI lacks a session store shared across its request processes and the
check-mode callbacks are unset in the upstream CLI. Use the daemon listener on
port 5252 for browser sessions, including with custom control servers. Synology and
QNAP authentication integrations are unavailable, so the CLI API denies access on
those devices. The Vite development-server mode
requires the upstream JavaScript sources and is unavailable in this build.
