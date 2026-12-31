# Formal models of the bulk pipeline

Two TLA+ specifications of `src/pipe/`, checked with TLC by `tools/dev make tla`. They check
the ownership, drain, retire and abandonment rules that AGENTS.md ("Rules") states for the
pipeline's threads, at small bounds.

| Model | C code |
| --- | --- |
| `PipeTx.tla` | The send ring: `pipe_tx.c` (loop side), `pipe_tx_thread.c` (lanes and sender), `pipe_crew.c`, and `pipe_drain`/`pipe_stop` in `pipe.c` |
| `PipeRx.tla` | The receive ring: `pipe_rx.c` (loop side), `pipe_rx_thread.c` (reader and lanes), `pipe_crew.c`, and the WireGuard and magicsock events that reach it: rekey, keypair promotion, `wg_lease_forget`, and rebinds through `magic_assert_idle` |

## How the models abstract the C code

- One action is one atomic step of one thread. The loop's nested calls (`end_stream` calls
  `stop_reading`, which calls `abandon`, which calls `crew_stop`) run on an explicit call
  stack, `lpc` and `stack`, so other threads interleave between every step of them.
- Every wait with a deadline (`retire`, `see`, `bell_take_within` in a join) may time out at
  any step, because a deadline is wall-clock time and the scheduler can delay any thread for
  longer. Abandonment and stranded threads are therefore reachable in every configuration.
- Bells are flags. A key is the number of its keypair, and `0` is a wiped key. Packet contents,
  crypto, counters and replay are not modelled: a group or train is an identifier with a fate
  (`fate`), and a lane's result is whether it opened the train with that train's own key.
- A descriptor duplicate is an identity plus the generation of the loop socket it copies. A
  rebind closes the loop socket and opens the next generation.
- WireGuard is reduced to its keypairs: which are live, which is current, and promotion of the
  next one when a packet under it authenticates.
- Every check an action makes writes the first failure into `err`, and the invariant `NoError`
  reports it with the trace that led there.

## What TLC checks

| Property | How | AGENTS.md rule |
| --- | --- | --- |
| A thread touches only the ring entry it holds | `busy[e]` records who holds each entry; every read or write of an entry by the loop, a lane, the sender or the reader checks it. Key copies are per-thread variables. | "each reads and writes only the ring entry it holds and its own lane" |
| No wiped keypair is used after `wg_lease_forget` | PipeRx: a live lane never copies a forgotten key from the ring (`LOpen`); `KeysLeave`: a forgotten key leaves the ring and the lease. PipeTx: `stop_threads` wipes every key no lane claimed (`NothingLeftWhenQuiet`). | "`wg_lease_forget` drops a wiped keypair" |
| No socket is closed while a duplicate may still be used, except by its abandoned owner | Closing `ring.socket`, the reader's `ring.fd` and the eventfds checks that no live thread may still use them; a send or read through a duplicate checks it is open and copies the current loop socket. `magic_assert_idle` checks that the reader no longer holds the socket. | "`magic_assert_idle` drains before a socket closes"; "An abandoned thread closes its duplicates on exit" |
| The loop reads TUN into the ring only where no thread is | `SendOp` checks that the entry `pipe_tx_slot` offers is not in flight, and `Txc3` that the ring's pages are not given back while the loop still has a group to copy out of them. | "each reads and writes only the ring entry it holds" |
| A drain never re-enters code that can drain | `guard` mirrors `pipe_enter`/`pipe_leave` and fails where `pipe_enter` would abort. | "A drain or retire never re-enters code that can drain" |
| Nothing references freed state after a drain or retire | A retire or hand-over checks no thread holds the entry. A new crew starts, and a new stream takes the ring, only once every stranded thread has exited. Eventfds close only once settled. | "Otherwise only engine stop, `wg_close` and `pipe_stop` drain" |
| The one-train loss after abandonment is the only loss | `OneTrainPerAbandon`: a reader reads from a socket it no longer holds at most once per abandonment. `TrainsSettle` and `GroupsAccounted`: every train and group ends delivered, retired, rejected by WireGuard, or closed with its socket, or is dropped by an abandonment or stop (what was in the ring) or a forget (its keypair's entries). | "a reader already past its stop check may consume and drop one train" |
| Stranded threads exit | `StrandedExit` (liveness). | "a missed thread deadline falls back to the synchronous path" |

Liveness assumes weak fairness for the loop and every thread, and strong fairness for the
sender's successful send: a socket that keeps refusing sends eventually takes one.

## Configurations

Each `Module_name.cfg` checks `Module.tla`. Times are for 4 workers and a 6 GiB heap.

| Configuration | Focus | Bounds | Distinct states | Time |
| --- | --- | --- | --- | --- |
| `PipeTx_drain` | Drains, rebinds and stops | Depth 2, 2 lanes, 4 groups, 1 rebind, 1 stop | 91,887,904 | 5m33s |
| `PipeTx_abandon` | Retire stalls and abandonment | Depth 2, 2 lanes, 6 groups | 28,537,685 | 1m46s |
| `PipeTx_ring` | Each lane strides over two entries, and the ring wraps | Depth 4, 2 lanes, 6 groups | 48,497,352 | 3m47s |
| `PipeTx_live` | `GroupsAccounted`, `StrandedExit` | Depth 2, 2 lanes, 2 groups, 1 rebind, 1 stop | 3,177,773 | 14m35s |
| `PipeRx_receive` | Streams starting, handing over, ending and abandoned | Depth 2, 2 lanes, 4 trains, 1 keypair | 76,935,687 | 4m51s |
| `PipeRx_forget` | A rekey and `wg_lease_forget` at every point of a stream | Depth 2, 2 lanes, 3 trains, 2 keypairs | 61,550,152 | 4m14s |
| `PipeRx_drain` | Rebinds and stops while a stream runs | Depth 2, 2 lanes, 3 trains, 1 keypair, 1 rebind, 1 stop | 142,596,357 | 12m35s |
| `PipeRx_live` | `TrainsSettle`, `KeysLeave` | Depth 2, 2 lanes, 2 trains, 2 keypairs | 7,090,454 | 22m31s |

Every configuration also checks the invariants `TypeOK` and `NoError`, plus
`NothingLeftWhenQuiet` (send) or `IdleClean` and `OneTrainPerAbandon` (receive). Bounds stop where
a configuration takes about 20 minutes under the cap: one more train for `PipeRx_drain`, or a
third keypair for `PipeRx_forget` (past 126 million states after 10 minutes, still growing),
goes beyond it. No configuration uses symmetry sets: lanes own entries by index, and groups,
trains and keys are ordered, so no constant is a set of interchangeable values. The
configurations are split by focus instead of combined into one large run.

## Running

```
tools/dev make tla                       # every configuration
tools/dev make tla TLA=PipeRx_forget     # one or more by name
```

`tools/tla.sh` runs TLC 1.7.4, pinned with its checksum in `tools/Dockerfile`, with a 6 GiB heap,
512 MiB of direct memory and 4 workers. TLC keeps fingerprints (`MSBDiskFPSet`) and its state
queue on disk under `build/tla/`, and writes each log to `build/tla/<name>.log`. `make tla` is not
part of `make check`. When a configuration grows past the cap, split it rather than raising the
cap: the machine is shared.

## Keeping the models in sync

- Each action's comment names the C function it models. A change to `src/pipe/`, to
  `wg_lease_forget` or `wg_lease_recall`, or to `magic_assert_idle` updates the matching
  actions in the same commit and runs `make tla`. `make quick` fails while a file listed in
  `sync.json` differs from the one the model last passed with (`tools/checks/formal_sync.py`).
- A counterexample is a trace in the log. If the C code can take those steps, it is a bug:
  add a failing unit test in `test/pipe/` and fix the code. If it cannot, the model is wrong:
  fix the model and say why in the commit.
- A new check is tested by breaking the model on purpose (for example, letting
  `stop_reading` give the socket back without waiting) and confirming TLC reports it.

## Limits

- The bounds are small: rings of 2 and 4 entries, 2 lanes, up to 6 groups or 4 trains, 2
  keypairs, and 1 rebind and 1 stop. A bug that needs more of any of these is not excluded.
- TLC explores interleavings under sequential consistency. The C code uses relaxed atomics for
  the ring key's words and the send ring's activity counter. Torn key reads are harmless (the
  tag check fails), and the activity counter only chooses between falling back and abandoning,
  both of which the models explore.
- `wg_lease_forget` reaches only the receive ring (`pipe_rx_forget`). A send entry keeps its key
  copy until a lane claims and wipes it or `stop_threads` wipes it.
- Not modelled: `pipe_tx_ready` (it waits through the same `wait_through` as `pipe_tx_room`),
  thread start failures, GSO fallback, partial sends beyond "the entry is done", the dispatch
  budget, and the idle release of the receive ring's pages.
