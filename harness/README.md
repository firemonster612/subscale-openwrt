# Differential harness

`tsharness` drives real TUN-based clients against the pinned Tailscale v1.104.7
control and relay implementations. Run builds and tests through `tools/dev`.

```sh
tools/dev make
tools/dev make harness
tools/dev build/tsharness list
tools/dev build/tsharness run -scenario up-status -impls ref -out /work/.cache/example
tools/dev build/tsharness diff -scenario ping2 -impls ref,ours
tools/dev build/tsharness diff -scenario fresh -impls ref-cli/ours-daemon
tools/dev build/tsharness all
tools/dev build/tsharness statecheck
tools/dev build/tsharness fuzz -op echo -n 1000 -seed 1
tools/dev build/tsharness fuzz -op all -n 1000 -seed 1
tools/dev make check
tools/dev make SCENARIO_JOBS=8 check
```

`run` requires an unused output directory, or an existing empty directory.
`diff` and `all` retain artifacts under `/work/.cache/harness/run-*` and print
their location. Build artifacts and run artifacts are already gitignored.
Neither the runner nor its children use the host's `/tmp`.

`tools/dev make bench` measures single-stream TCP with iperf3 in both directions
over a direct tunnel. `BENCH_IMPLS` lists node pairs (default `ours ref`).
`BENCH_ENV` gives semicolon-separated `NAME=value` entries for both ours daemons
(default one empty entry), for example `BENCH_ENV="A=1;A=2"`.
`BENCH_RUNS` defaults to 5 and `BENCH_SECONDS` to 10 per direction.
`BENCH_CPUS` is a taskset CPU list (default the eight highest available CPU IDs).
Trials interleave configurations, with a fresh pair each time.
Raw samples and machine settings go in `build/bench/<UTC timestamp>/{runs,metadata}.tsv`.
Fewer than three complete bidirectional runs in any configuration fails the command.

`lab -impls ours,ours,ref -out DIR` holds a network up for driving by hand: control,
DERP and one logged-out daemon per implementation in the container's own namespaces.
It prints the container, each node's namespace, PID and directory, the CLI prefix
(`docker exec <container> ip netns exec tsn<i> …/tailscale --socket=…`) and the `up`
command that logs the node in, then runs until SIGINT or SIGTERM
(`docker stop -t 30 <container>`). Stopping writes `rss.txt` as a scenario does.

`lan -ip ADDRESS` serves control, DERP and STUN on one of this machine's addresses and prints
the login server URL, for nodes on other machines (`.agents/skills/verify-subscale/router-bench`).

An implementation is `ref`, `ours`, or a cross pairing that links one side's
CLI with the other side's daemon: `ref-cli/ours-daemon` or `ours-cli/ref-daemon`.
Both CLIs and both daemons speak LocalAPI, so a pairing that differs from the
reference baseline is a LocalAPI parity bug on the daemon or the CLI side.

`all` runs each scenario's reference baseline, each single replacement with ours,
and all ours. Scenarios registered with `byName: true` run only when named
explicitly with `-scenarios`, `run` or `diff`. A one-node scenario runs all ours
once and also runs both cross pairings.
PASS means identical transcripts, successful scenario completion, and RSS within
budget. FAIL means an observable difference, failed client behavior, or excessive
RSS. ERROR means setup, execution, or artifact I/O failed. A scenario reports what an
implementation did wrong with `fail` (harness/scenario/scenario.go), which makes the
variant FAIL; every other error it returns is ERROR. A failed reference
baseline is ERROR and skips that scenario's variants. Failures print a unified
diff and retain logs. `run` exits zero only for a completed, within-budget run;
`diff` and `all` also require transcript equality.

`SCENARIO_JOBS` bounds concurrent variants and independent build groups. It defaults
to half the available CPUs, at least one. Set it as a make variable or environment
variable; `tools/dev` forwards it. Each scenario's reference baseline finishes before
its variants start. Each worker and its reference processes use `GOMAXPROCS=2`
to keep Go scheduler and garbage-collector work bounded across workers.
Omit profiles divide the same budget between concurrent profiles,
and single-tag builds finish before profiles start to avoid overlapping build outputs.
`SCENARIO_JOBS=1` runs these groups serially. Each gate reports wall seconds and retains
its output in `build/check-logs/<gate>.log` and timing in `<gate>.log.seconds`.
Each variant reports a `TIME` line and keeps its output in `worker.log`.
When the parallel runner landed, a full `make check` on 32 CPUs took about 830 s at the
default of 16 workers against about 3,300 s with `SCENARIO_JOBS=1`, with the same 428
cases and the same peak daemon memory; each gate's `.log.seconds` gives today's numbers.

## Daemon and CLI contract

Both implementations receive these exact daemon flags, with per-node paths:

```text
--state=<node-dir>/state
--statedir=<node-dir>
--socket=<node-dir>/tailscaled.sock
--tun=ts0
--port=0
```

`--tun=ts0` requests a real kernel TUN. Port zero requests a kernel-assigned UDP
port. Each CLI invocation starts with `--socket=<node-dir>/tailscaled.sock`.
The scenario commands are:

```text
up --login-server=http://10.99.0.1:<port> --hostname=node<i> --accept-dns=false --netfilter-mode=off --timeout=20s
status --json
ip -4
ping -c 1 <peer-tailscale-ipv4>
```

Netfilter is disabled because routing between these two private namespaces needs
no firewall rules. DNS configuration is disabled to preserve the container's
resolver. Startup polls use `status --json`; the runner also uses `ip -4` to
discover ping destinations. These internal probes are omitted from transcripts.

Reference paths are `/opt/ref/tailscaled` and `/opt/ref/tailscale`. Ours defaults
to `/work/build/x86_64-musl/subscaled`. Override it inside the container:

```sh
tools/dev env OURS_BIN=/work/build/x86_64-glibc/subscaled build/tsharness run -scenario up-status -impls ours -out /work/.cache/glibc-run
```

`REF_DIR` likewise replaces `/opt/ref`, and `all -scenarios a,b` runs only those scenarios.
`make PROFILE=balanced omit-scenarios` uses both to compare a build with omitted features
against the reference built with the same `ts_omit_` tags and its original dependency closure.
A scenario that takes another path in such a build asks `node.omits(tag)`, which reads the
build's own tags through `sys.DaemonOmits`, never the behaviour under test.
The router keeps SSH without netstack by project decision. Its `ssh_*` scenarios run separately
against `/opt/ref`, the full SSH-enabled reference; all other omit scenarios use the tagged
reference. `us-ssh` runs exec, exit status, PTY, environment and concurrent-session checks into
a userspace node in all 16 CLI/daemon pairings.

Native x86_64 is the default scenario target. Per-node symlinks named `tailscaled` and `tailscale`
preserve multicall dispatch. The same environment applies to both daemons:
`TS_NO_LOGS_NO_SUPPORT=true`, `TS_LOGS_DIR=<node-dir>`,
`TS_DEBUG_ENV_FILE=<empty-node-file>`, `TS_ASSUME_NETWORK_UP_FOR_TEST=1`,
`TS_PANIC_IF_HIT_MAIN_CONTROL=1`, and `TS_DISABLE_PORTMAPPER=1`.
These upstream test settings suppress external logging, host env-file loading,
and port mapping. Scenario `logtail` turns logging on against its own log sink at
`TS_LOG_TARGET`, which records URLs, headers and envelope keys but no log text. They do not replace the control or data plane protocols.

## Topology and ownership

Each variant runs in a separate process with private network, mount and PID namespaces.
Its root namespace owns bridge `tsbr0`, `10.99.0.1/24`. Node i owns
namespace `tsn<i>`, loopback, veth `eth0` at `10.99.0.<10+i>/24`, and TUN `ts0`.
The bridge ends of the veths are `tsv<i>`. Each node routes through 10.99.0.1.
Node namespaces set `net.ipv6.ip_nonlocal_bind=1`: a new address on the TUN stays
tentative until the kernel's addrconf work runs, which under load is long enough for
a PeerAPI bind to fail and the reference to fall back to port 1. TUN devices skip DAD,
so `accept_dad` does not shorten that window.
Control HTTP, DERP TLS, and STUN UDP bind to 10.99.0.1 on ephemeral ports.

Control uses `tstest/integration/testcontrol.Server`. DERP uses upstream
`derpserver.New`, `Handler`, and `AddWebSocketSupport`, with `httptest` TLS and
`InsecureForTests` in the DERPMap, matching `integration.RunDERPAndSTUN`.
That helper and `stuntest.ServeWithPacketListener` require `testing.TB`, which
cannot be constructed by a CLI. `sys.StartDERP` manages their service lifetimes
itself and uses upstream `net/stun.ParseBindingRequest` and `stun.Response` for
the STUN datagram loop; `sys.ListenServer` binds control and the other test servers. No control, DERP, or STUN codec is reimplemented.
`AllOnline` and `AllNodesSameUser` are enabled on testcontrol.

Topology names, addresses, ports and firewall rules are scoped to each worker.
A private `/run` also isolates namespace handles and firewall locks. A unique
`TMPDIR` backs the worker's `/tmp`; a private root home preserves shell startup
files while isolating SSH shell history. Each worker copies and mounts `/etc`,
so resolvconf changes and backups cannot alter another worker's DNS baseline.
Daemon state, Unix sockets and logs live
in each variant's artifact directory. DoH root-bundle environment changes stay
in the worker process. Each worker has its own `/proc` view, so CLI daemon discovery
cannot see other variants. Its nodes, RSS samplers and SSH memory helpers share that
worker's PID namespace and still read each daemon's own `/proc/PID/status`.
`/proc/sys` stays read-only, matching the dev container.

The runner refuses to take over existing bridges or namespaces within a worker.
Each run owns its cleanup stack; daemons stop before services, links, and
namespaces. SIGINT and SIGTERM cancel commands and unwind the same cleanup path.
The parent sends SIGTERM to cancelled workers so they can clean up. SIGKILL cannot
run cleanup.

## Transcript contract

The disabled-SSH check configures OpenSSH with `LogLevel QUIET` in its worker's
private home. OpenSSH's own EOF versus EPIPE teardown diagnostic depends on process
scheduling. The check compares the exact Tailscale proxy-dial diagnostic and exit
255 with that external diagnostic disabled.

Each line is `key: JSON-value`, in scenario order. CLI observations contain
argument arrays, exit codes, and separately normalized stdout and stderr. The default status observation retains only:

- `BackendState`.
- `Self.HostName`, `Self.TailscaleIPs`, `Self.Online`, `Self.ExitNode`, `Self.ExitNodeOption`.
- `ExitNodeStatus`, when present.
- Peers sorted by `HostName`, with `HostName`, `TailscaleIPs`, `Online`, `ExitNode` and
  `ExitNodeOption`.

Control snapshots use the server's cloned nodes and its `HoldMapRequest` hook:

- Hostinfo: `OS`, `Hostname`, `ShieldsUp`, `ShareeNode`, `RoutableIPs`, `RequestTags`, `ExitNodeID`.
- MapRequest: `Version`, `Stream`, `OmitPeers`, `KeepAlive`, `Compress`.

MapRequest flag tuples are deduplicated and sorted per node. Repeated endpoint
updates and request arrival order depend on scheduling. Architecture, Go version,
build version, log IDs, endpoint ports, service discovery, and netcheck timings
are excluded. In particular, `GoArch` is never observed.

`fresh` records a node that never logged in: `status --json`, `status`, `ip -4`,
an `up` against a login server that refuses connections (port 1 on the bridge)
with `--timeout=3s`, then `status --json` again. It needs no control snapshot.
CLI observations include normalized stdout and stderr as separate fields, including
the errors of `ip` and `up`. Status `Health` strings remain outside the stable
status subset.

`localapi-permissions` runs the pinned CLI as uid 65534 inside the node's
namespace against each daemon. It compares denied writes, method-check ordering,
and allowed reads for every served endpoint, then checks `down` with an unset,
valid, and unknown operator user.

`localapi-head` checks that every served endpoint, unknown routes, and foreign
Host rejections send headers without body bytes. It compares Content-Length and
transfer encoding with the reference. Forwarding diagnostics already have
different GET bodies, so their HEAD lengths are checked against each daemon's
own GET body length instead of comparing warning text.

`up-status` records up, status, ip, then the control snapshot. `ping2` brings up
both nodes, records CLI pings both ways, kernel pings both ways, both statuses,
then both control snapshots. Kernel ping runs `ping -c 3 -W 2` and records only
success or failure. CLI ping uses `--until-direct=false` and retains reply text,
count, and errors while normalizing the selected path. Under CPU load even the
reference's first pong can arrive over DERP before direct discovery finishes;
requiring a direct reply with `-c 1` makes successful delivery fail randomly.
`ping2-derp` keeps the default `--until-direct=true` and adds a blackhole route
between the two namespaces, so peers can only reach each other through DERP;
the reference's `ping -c 1` then fails with
`direct connection not established`. A failed CLI ping
is recorded rather than ending the scenario, so the kernel pings still run. Raw ping
stdout remains in each node's `ping.txt` for diagnosis.

`exit-node` gives node1's namespace a dummy "internet" interface at
198.51.100.1/24 and turns on `rx-udp-gro-forwarding` on its eth0, so the
reference's UDP GRO warning (which depends on its TUN's offloads) stays out of
the comparison. node1 runs `up --advertise-exit-node`, control approves the exit
routes, and node0 uses node1 with `--exit-node`, then adds
`--exit-node-allow-lan-access`, then clears it. Each step records table 52 and
the policy rules, and kernel pings to the internet, node1's LAN, a plain peer
(node2) and node0's LAN. `status` text keeps each row's IP, name, owner, OS and
exit node role, plus the CLI's `# Funnel:` section when present. `exit-node list`
keeps the full STATUS column.

While node0 uses the exit node, the scenario also flaps node0's eth0 (down 1.5 s,
then up with its default route restored). After traffic recovers through node1 and
netmon has replaced the DERP and magicsock sockets, `ss -e` must show
`fwmark:0x80000` on node0's control, DERP and magicsock sockets, so table 52 never
captures them. The reference also redials control after the flap, because it
pauses its control client while every link is down. Ours keeps its connection,
so the transcript compares only the DERP and magicsock replacements.

`exit-node-mullvad` adds a WireGuard-only exit node, a wireguard-go device in the
runner's namespace without disco or DERP, with a masquerade address for node0.
node0 pings an internet address through it, and the device records the source
address it saw.

Normalization replaces node, machine, and disco keys with numbered placeholders
by first appearance. It also replaces run directories, control URLs, timestamps,
durations, latency values, IP ports, and labeled PIDs. The default status observation omits fields outside its subset.

The two-node `whois-wait` and `status-json-routes` scenarios record the full
`status --json` and `status --json --peers=false` bodies, including empty fields
and the CLI's JSON formatting. The route scenario selects a peer that advertises
both default routes and an approved IPv4 subnet. Each scenario waits for the
corresponding control data before taking a snapshot. `whois-wait` also compares
the entire `whois --json` body with a shared control Hostinfo fixture, so the two
daemons see identical host and language-runtime inputs.

For these JSON bodies, the transcript numbers public node, machine and disco
keys across observations, replaces nonzero wall-clock timestamps for
`LastSeen`, `LastWrite`, `LastHandshake` and `KeyExpiry`, and replaces socket
ports assigned by the kernel while preserving their IP addresses. The route
scenario also replaces the control server's registration timestamps in
`Created`. Zero timestamps and the dates supplied by the `whois-wait` fixture
remain literal. The control
fixture sorts the legacy capability list it generates from a Go map, so both
clients receive the same input order. The snapshots are taken before sending
WireGuard traffic, so counters and path selection stay in the comparison.

`statecheck` passes one node directory between daemons: the reference logs in;
ours loads its state file and must serve byte-identical prefs and report a node
key; our CLI's `down` makes ours rewrite the file; the reference then loads that
file, must come up `Stopped`, and after `up` must reach `Running` with the same
node key and without registering a second node. Ours cannot show the node key
in status itself until it has a netmap.

`startupcheck` starts daemons that must fail (a blocked LocalAPI socket, no free
UDP port) and checks that each exits 1 and leaves `ip rule` and the links as they
were. It then starts both daemons on state files `store.New` rejects and on a
missing state directory, and diffs their log line, `status`, `status --json`,
`up` and `login`; each transcript is saved as `state-<case>.txt`.

`sdnotify` listens on the daemon's `NOTIFY_SOCKET` and compares each datagram
through startup, login and logout. It preserves message boundaries, order and
whitespace. Run it with `build/tsharness diff -scenario sdnotify -impls ref,ours`.

`node<i>.log` captures daemon output. `rss.txt` and scenario output report peak
`RssAnon`, `VmHWM` and current private RSS in kB for our daemons. The harness pins
the executable inode as well as PID start time, so launcher memory before exec
cannot be attributed to the daemon. Scenario launches use ptrace exec and exit
stops to sample the target before its first instruction and just before exit,
including immediate startup rejection. A separate sampler reads
`/proc/PID/status` every 50 ms and at the end, retaining observed transient
allocations in the anonymous peak. The tiers allow 2048 kB (eco) and 3072 kB (balanced, max)
of peak `RssAnon`, and 6144 kB (eco), 8192 kB (balanced) and 10240 kB (max) of `VmHWM`; max
carries more resident code and assets in its statically linked x86_64-musl binary.
The harness reads `build-profile` beside the selected binary and applies the balanced
ceiling if the file is absent. Keep the file alongside a copied full binary.

`make check` runs `make router-memory` with the x86_64-musl balanced tier and all
Subscale nodes. It covers login, peer traffic, subnet routes, exit nodes, DNS lookups,
SSH, and the same three load scenarios as `make load-scenarios`.
`make memory-everyday` runs the max tier, and `make router-memory` also runs
the everyday check for balanced. Each uses the median of three fresh samples
in each state, with a 5% tolerance on its recorded budgets. Both tiers gate
`RssAnon`, and balanced also gates `VmRSS`. The max build's everyday `VmRSS`
is informational and tracks its text residency.

`pipeline-churn` and `tun-bulk-path` at `UTS_LEVEL=max` allow 8192 kB of
`RssAnon` and 24576 kB of `VmHWM` for the desktop build. `pipeline-churn` defaults
to `max` and accepts `balanced` or `eco` for comparison. Private RSS is
`Private_Clean + Private_Dirty` from `smaps_rollup`, without a separate ceiling.
Memory stays out of transcript comparisons. Missing fields or an already-exited
daemon fail memory verification. The harness uses `/proc` for its peaks instead
of `wait4` Maxrss.

## Oracle protocol

Requests and responses are one flat JSON object per line. Binary fields are
lowercase hex. Every operation returns `{"hex":"..."}` on success. Each op
has a seeded generator and a Go reference function. The same seed reproduces
an op's inputs whether selected alone or through `all`.

`build/tsharness fuzz -list` prints every operation in `-op all` order, with the file and
line that registers it and its request fields. To add one, call `registerOp` from an
`init` in a `harness/oracle/fuzz_<area>.go` with the op's fields, generator and Go
reference, and on the C side write `probe_<name>` in a `test/probe/probe_<area>.c` and add
`OP(<name>)` to `test/probe/probe_ops.def`; `TestProbeOpsMatchOracle` fails until both
sides list the op.

The C probe bounds lines at 32767 characters and field values at 16383 bytes, with JSON
parsing kept entirely under `test/`.
Unknown operations return `{"err":"unknown op"}`. Fuzzing stops at each op's
first mismatch, prints its seed, case, input, expected and actual result, then
continues to the next op. `-op all` exits nonzero for missing C operations and
prints a final `not implemented` list.
