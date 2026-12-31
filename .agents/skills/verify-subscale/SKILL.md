---
name: verify-subscale
description: Build, launch and drive Subscale's daemon (subscaled) and its tailscale CLI by hand in the dev container, on a small tailnet run by the harness's test control server, next to nodes running the Tailscale v1.104.7 reference client. Covers the max, balanced and eco tiers. Use to prove a change works in the real app.
---

# Verify Subscale

`$GUIDE` is this directory: `GUIDE=.agents/skills/verify-subscale`. `$GUIDE/drive` is its helper; run it with no arguments for its usage. It needs Docker, `jq` and a Linux host. Run every command on the host, from the root of the checkout whose change you are proving. `RUN` is a name you pick for this run, such as `RUN=$(date +%m%d-%H%M)-ping`; reuse it for every step.

Everything builds and runs inside the dev container through `tools/dev`. A lab is one long-lived dev container running `build/tsharness lab`: a bridge `tsbr0` at 10.99.0.1, the harness's in-process test control server (Tailscale's `testcontrol`), a DERP relay and STUN server on the bridge, and one daemon per node in network namespace `tsn<i>` with a kernel TUN `ts0`. No Tailscale account or auth key is involved: control accepts any login.

## Launch

1. Build ours, the harness and its helpers:

   ```sh
   tools/dev sh -c 'make && make harness'
   ```

   About 30 s with warm caches. It ends with `ok  	tailscale.com/tstest/integration/testcontrol`. This builds the max tier, `build/x86_64-musl/subscaled`. For another tier, name it:

   ```sh
   tools/dev make TARGET=x86_64 LIBC=musl PROFILE=balanced   # or eco
   ```

   That gives `build/x86_64-musl-balanced/subscaled`.

2. Start the lab. The argument lists one implementation per node: `ours`, `ref`, `ref-cli/ours-daemon` or `ours-cli/ref-daemon`. The default is `ours,ours,ref`.

   ```sh
   $GUIDE/drive start $RUN ours,ours,ref
   # another tier:
   OURS_BIN=/work/build/x86_64-musl-balanced/subscaled $GUIDE/drive start $RUN ours,ours,ref
   ```

   It returns once the daemons serve their sockets and prints the handles, ending with `lab: ready; stop with: docker stop -t 30 <container>`. On failure it prints the lab log and exits 1. The daemons start logged out (`NeedsLogin`).

3. Log every node in, in order, so node`i` gets 100.64.0.`i+1`:

   ```sh
   for n in node0 node1 node2; do $GUIDE/drive up $RUN $n; done
   ```

   Each prints `Warning: netfilter=off; configure iptables yourself.` and exits 0.

4. Ready means `$GUIDE/drive doctor $RUN Running` prints `ok` for every node and `$GUIDE/drive cli $RUN node0 status` lists all nodes. That is the baseline state in [features/README.md](features/README.md).

A lab holds the bridge and namespaces inside its own container, so several labs, and other agents' scenario runs, run side by side. Drive only a lab this run started, by its `RUN`.

## Doctor

```sh
$GUIDE/drive doctor $RUN            # any state
$GUIDE/drive doctor $RUN Running    # also require BackendState Running
```

Read-only. One line per node, exit 0 only when every line is `ok`:

```text
ok node0 pid=51 exe=/work/build/x86_64-musl/subscaled expected=/work/build/x86_64-musl/subscaled same-bytes=yes state=Running VmHWM: 6056 kB;RssAnon: 1380 kB
```

- `exe` is the running daemon's `/proc/PID/exe`. It must equal the build you started with (`expected`). `same-bytes=yes` means its bytes still match that file. A rebuild while the lab runs gives `same-bytes=no` or an exe ending in ` (deleted)`: stop and start a new lab. `--version` cannot tell builds apart, since ours prints the reference's version string.
- `state` is `BackendState` from `tailscale status --json` over the node's socket. `(no answer)` means the socket is dead. Read `~/.cache/subscale-verify/$RUN/lab.log`.
- `VmHWM` and `RssAnon` are the daemon's current values. `AGENTS.md` ("Hard limits") gives each tier's ceilings.

## Drive

| Handle | What it runs |
| --- | --- |
| `$GUIDE/drive cli $RUN node<i> ARGS...` | That node's `tailscale --socket=<node dir>/tailscaled.sock ARGS...` inside `tsn<i>`, through `docker exec`. The CLI matches the node's implementation. |
| `$GUIDE/drive ns $RUN node<i> CMD...` | Any program inside `tsn<i>`: `ping`, `ip`, `ss`, `nc`. Traffic to a 100.64.0.x address goes through the node's TUN, which is what an application on the device does. |
| `$GUIDE/drive rec $RUN LABEL cli\|ns node<i> ...` | Runs the same command and saves command, stdout, stderr and exit code to `~/.cache/subscale-verify/$RUN/transcripts/LABEL.txt`, and prints them. |
| `$GUIDE/drive up $RUN node<i>` | The node's `up --login-server=<control> --hostname=node<i> --accept-dns=false --netfilter-mode=off --timeout=20s`, the harness's standard login. |

Addresses: node`i` has LAN address 10.99.0.`10+i` on `eth0`, hostname `node<i>`, and the tailnet address control gave it (`$GUIDE/drive cli $RUN node<i> ip -4`). Control, DERP and STUN listen on 10.99.0.1.

Flags that change DNS or firewall state (`--accept-dns=true`, `--netfilter-mode=on`) change only the lab container, which is deleted at stop. The lab has no userspace-networking node; the `us-*` scenarios cover that.

The feature map is [features/README.md](features/README.md). Drive a mapped feature from its file. For an unmapped one, drive it with these handles and write its file in the shape `features/README.md` gives.

## Compare

The reference client is the authority on what a command should print. Three pairings matter:

- **Ours with ours**: `$GUIDE/drive start $RUN ours,ours,ref`, between node0 and node1.
- **Ours with the reference**: the same lab, between node0 or node1 and node2. CLI/daemon mixes (`ref-cli/ours-daemon`, `ours-cli/ref-daemon`) find LocalAPI differences.
- **Reference alone**: node2 in the same lab, or `$GUIDE/drive start $RUN-ref ref,ref,ref` for a full baseline.

Run the same command from a reference node and from one of ours against the same target, and diff what the user sees. Normalize ports and timings first:

```sh
EV=~/.cache/subscale-verify/$RUN; mkdir -p $EV/compare
for n in node0 node2; do
  $GUIDE/drive cli $RUN $n ping --until-direct=false -c 2 node1 > $EV/compare/$n.out 2>&1; echo "exit $?" >> $EV/compare/$n.out
  sed -E 's/:[0-9]+ in /:PORT in /; s/ in [0-9.]+[mµn]?s$/ in T/' $EV/compare/$n.out > $EV/compare/$n.norm
done
diff $EV/compare/node0.norm $EV/compare/node2.norm && echo SAME
```

For a byte-exact comparison of a whole flow, the scenarios do this with normalized transcripts: `tools/dev build/tsharness diff -scenario ping2 -impls ours,ref` (list them with `tools/dev build/tsharness list`). To compare against the base commit instead of the reference, add a worktree at the base (`git worktree add <dir> <base>`), build there, and run `$GUIDE/drive start` from it with another `RUN`.

## Evidence

Everything goes to `~/.cache/subscale-verify/$RUN/`, outside every checkout, and survives cleanup:

- `lab.log`: the handles, the lab's stop line, and any memory ceiling failure.
- `transcripts/<label>.txt`: each driven command through `$GUIDE/drive rec`.
- `status-<node>-before.json` and `-after.json`: `$GUIDE/drive cli $RUN <node> status --json > ~/.cache/subscale-verify/$RUN/status-<node>-before.json`, taken before and after the action.
- `lab/node<i>.log` and `lab/rss.txt`, copied by `$GUIDE/drive stop`. `rss.txt` has one line per daemon of ours: `node0: peak RssAnon 1436 kB; VmHWM 6112 kB; private RSS 1436 kB`. Record both peaks against the tier's ceilings in your report. Above a ceiling, `lab.log` ends with a `node<i> RSS:` error.

Proof takes the user's path: the CLI over the daemon's socket, and traffic through the TUN. A change to state is confirmed from a second view: `status --json`, the peer's side, or the daemon's log.

## Cleanup

```sh
$GUIDE/drive stop $RUN
```

It stops the lab's container by the ID in `lab.log` (`docker stop -t 30`), which sends SIGTERM to `tsharness lab`, and takes a few seconds. The lab stops every daemon with SIGTERM, records its memory, deletes the bridge and namespaces and stops control. The container is `--rm`, so nothing survives it. Then it copies the logs and `rss.txt` to `~/.cache/subscale-verify/$RUN/lab/` and deletes `.cache/verify/$RUN` from the checkout through `tools/dev`. It prints the lab's last lines and `rss.txt`.

Confirm: `docker ps -q --filter id=<container>` prints nothing, and `ls ~/.cache/subscale-verify/$RUN/lab` lists `node0.log` and `rss.txt`.

If `$GUIDE/drive start` failed, the lab container has already exited. Remove its state with `tools/dev rm -r /work/.cache/verify/$RUN`. Stop only the container named in this run's `lab.log`. Other agents run `subscale-dev` containers and their own daemons on this machine at the same time, so never stop containers by image or kill `subscaled` or `tailscaled` by name.

## On a router

Prerequisite: an OpenWrt router with the firmware the SDK was built for, reachable as root over SSH, and its owner's go-ahead for this run. The lab above is x86_64 and cannot show a router's speed, its NAT, or the package's scripts.

- **An installed package.** `packaging/openwrt/smoke-test.sh`, as `docs/ROUTER.md` ("Testing on a device") describes.
- **Speed, CPU and RAM.** `$GUIDE/router-bench` (its header has the usage). It installs nothing: the daemons run from the router's RAM disk with their own TUN, port and state, and it removes them on exit. Compare builds only within one run, which alternates them round by round. The same binary has measured 89 and 111 MB/s in separate runs, so a number from another run is not a baseline.

## Known traps

- **Files written through `tools/dev` are owned by root on the host** (`build/`, `.cache/`, anything `make format` rewrites). A host `git checkout`, editor save or `rm` can fail on them. To take a file back, copy it and rename the copy over it (`cp f f.new && mv f.new f`). Delete root-owned paths with `tools/dev rm -r /work/<path>`.
- **A host redirect into `build/` or `.cache/` fails with `permission denied`** once the container has created them, and a `cmd > build/x.log && ...` chain then stops before its first command. Send host-side logs to `~/.cache/subscale-verify/$RUN/` or another directory you own.
- **Format through `tools/dev sh tools/checks/format.sh --fix`.** It hands files back to the repository owner. A bare `tools/dev clang-format -i` leaves them owned by root.
- **Do not rebuild in a checkout while a check or a lab runs from it.** The run fails for reasons that are not the change's. Keep a second worktree for long checks.
- **Run `git` on the host.** The container mounts the repository's history read-only.
- **Each `tools/dev` call is a new container.** Namespaces and daemons from one call do not exist in the next. A running lab is reached only through `docker exec <container>`, which `drive` does.
- **zsh does not split a command stored in a variable**, so `$cmd` with the printed CLI prefix fails with `no such file or directory`. Use `$GUIDE/drive cli`, or `sh -c "$cmd"`.
- **A loaded machine makes scenarios time out.** Check `uptime`. At a load average above about 20 on a 32-core host, `make check` reports `FLAKY` variants, which it reran once alone and which then passed. Those are not regressions. The lab's CLI commands are not timing-sensitive.
- **The aarch64 unit and fuzz steps run under qemu-user**, which cannot answer some netlink requests (policy-rule queries, `RTM_GETRULE`). Tests that need them skip with a printed reason. A failure only under QEMU may be the emulator.
- **`make harness` rebuilds the harness's C helpers; `make quick` does not.** A stale helper fails `netfiltertransactioncheck`. Run `make harness` after pulling harness changes and before `drive start`.
- **`tailscale ping` stops at the first direct pong.** `--until-direct=true` is the default, so `-c 3` prints one line once the path is direct. Pass `--until-direct=false` to get every reply.
- **Never use the host's `/tmp`.** Inside the container `TMPDIR` is `/work/.cache/tmp`.
