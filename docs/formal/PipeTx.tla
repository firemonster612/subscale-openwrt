------------------------------- MODULE PipeTx -------------------------------
(* The bulk pipeline's send ring: src/pipe/pipe_tx.c (the loop's side),
   src/pipe/pipe_tx_thread.c (lanes and sender), src/pipe/pipe_crew.c (start,
   join with a deadline, stranded threads) and the drains in src/pipe/pipe.c.
   docs/formal/README.md says what this proves and how to keep it in sync.

   One step of a process is one atomic step here. Every wait that has a
   deadline in C may time out at any moment, because a deadline is wall-clock
   time and the scheduler may delay any thread for longer. A group is one
   pipe_send call; groups never merge into one entry.

   The TUN callback may read a group straight into the head entry, past its
   count (pipe_tx_slot), before it calls pipe_send. Threads never touch packets
   past count, so the loop may still copy the group out after publishing that
   entry, until pipe_send returns. *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    Depth,   \* PIPE_TX_DEPTH
    Lanes,   \* cipher lanes, tx.crew.lanes (1..PIPE_LANES)
    Groups,  \* pipe_send calls the TUN side makes
    Rebinds, \* magicsock rebinds: magic_assert_idle, then close and reopen the socket
    Stops    \* pipe_stop calls (configuration change, shutdown)

ASSUME /\ Depth \in 1..8 /\ Lanes \in 1..2 /\ Groups \in 1..8
       /\ Rebinds \in 0..3 /\ Stops \in 0..3

Ent     == 0..(Depth - 1)
S       == Lanes                \* the sender, the ring's ordered thread
Threads == 0..Lanes             \* lanes 0..Lanes-1, then the sender
Loop    == Lanes + 1            \* the event loop, as a holder of an entry
G       == 1..Groups
Dups    == 1..Groups            \* at most one duplicate per filled entry
None    == "none"
NoRun   == Depth                \* cur.run when the group was read outside the ring

VARIABLES
    \* ring entries (struct pipe_tx_entry); bells are 0 quiet, 1 rung
    plain, sealed, sent,
    kp,        \* key_pending: the entry holds a key copy no lane claimed
    egrp,      \* the group the entry carries
    efd,       \* the duplicate the entry sends through (e->fd)
    busy,      \* who is reading or writing the entry right now
    \* shared ring state and descriptors
    stop, intr, intrOpen,
    ringSock,  \* ring.socket[slot]: the duplicate, 0 for -1
    dupOpen,   \* duplicates not yet closed
    dupGen,    \* which loop socket each duplicate copies
    nextDup,
    sockGen,   \* the loop's socket: a rebind closes it and opens the next
    \* threads
    pc, idx,   \* idx: the entry the thread waits for or holds
    tkey,      \* a lane holds a key copy on its stack
    tst,       \* the loop's view (enum pipe_thread_state)
    \* the loop; cur: the group being sent and the entry it was read into
    lpc, stack, tail, inflight, staging, running, enabled, guard, cur,
    wtLeft, wtOk, wtRetired, wtPoll, progressed,
    \* bookkeeping
    fate,      \* new, ring, sync (declined), sent (retired), dropped (abandoned)
    rebinds, stops, err

entryVars == <<plain, sealed, sent, kp, egrp, efd, busy>>
sockVars  == <<stop, intr, intrOpen, ringSock, dupOpen, dupGen, nextDup, sockGen>>
thrVars   == <<pc, idx, tkey, tst>>
loopVars  == <<lpc, stack, tail, inflight, staging, running, enabled, guard, cur>>
waitVars  == <<wtLeft, wtOk, wtRetired, wtPoll, progressed>>
envVars   == <<fate, rebinds, stops, err>>
vars == <<entryVars, sockVars, thrVars, loopVars, waitVars, envVars>>

Filling == (tail + inflight) % Depth
\* Record the first broken property; the invariant NoError reports it.
Chk(ok, msg) == IF err # None \/ ok THEN err ELSE msg
\* pipe_crew_settled: no thread is stranded, or each stranded one has exited.
Settled == \A t \in Threads : tst[t] # "stranded" \/ pc[t] = "gone"
\* After stop, a sender that has not exited will close ring.socket itself.
SenderMayClose == stop /\ pc[S] # "gone"
NextNew == CHOOSE g \in G : fate[g] = "new" /\ \A h \in G : fate[h] = "new" => g <= h
AnyNew == \E g \in G : fate[g] = "new"

Init ==
    /\ plain = [e \in Ent |-> 0] /\ sealed = [e \in Ent |-> 0] /\ sent = [e \in Ent |-> 0]
    /\ kp = [e \in Ent |-> FALSE] /\ egrp = [e \in Ent |-> {}]
    /\ efd = [e \in Ent |-> 0] /\ busy = [e \in Ent |-> {}]
    /\ stop = FALSE /\ intr = FALSE /\ intrOpen = FALSE
    /\ ringSock = 0 /\ dupOpen = {} /\ dupGen = [d \in Dups |-> 0] /\ nextDup = 1
    /\ sockGen = 0
    /\ pc = [t \in Threads |-> "gone"] /\ idx = [t \in Threads |-> 0]
    /\ tkey = [t \in Threads |-> FALSE] /\ tst = [t \in Threads |-> "none"]
    /\ lpc = "top" /\ stack = <<>> /\ tail = 0 /\ inflight = 0 /\ staging = FALSE
    /\ running = FALSE /\ enabled = TRUE /\ guard = {} /\ cur = [g |-> 1, run |-> NoRun]
    /\ wtLeft = 0 /\ wtOk = TRUE /\ wtRetired = FALSE /\ wtPoll = FALSE /\ progressed = FALSE
    /\ fate = [g \in G |-> "new"]
    /\ rebinds = Rebinds /\ stops = Stops /\ err = None

Call(proc, ret) == lpc' = proc /\ stack' = <<ret>> \o stack
Return == lpc' = Head(stack) /\ stack' = Tail(stack)
Goto(p) == lpc' = p /\ UNCHANGED stack

(***************************************************************************)
(* Loop helpers. Each changes only the variables it names.                *)
(***************************************************************************)

\* pipe_publish: hand the entry being filled to its lane.
Publish ==
    /\ plain' = [plain EXCEPT ![Filling] = 1]
    /\ busy' = [busy EXCEPT ![Filling] = @ \ {Loop}]
    /\ inflight' = inflight + 1
    /\ staging' = FALSE

\* retire: take sent on the oldest entry, account for it, and count it free.
Retire ==
    /\ sent[tail] = 1
    /\ sent' = [sent EXCEPT ![tail] = 0]
    /\ err' = Chk(busy[tail] = {}, "loop retires an entry a thread still holds")
    /\ fate' = [g \in G |-> IF g \in egrp[tail] THEN "sent" ELSE fate[g]]
    /\ egrp' = [egrp EXCEPT ![tail] = {}]
    /\ tail' = (tail + 1) % Depth
    /\ inflight' = inflight - 1

\* close ring.socket: pipe_tx_close_sockets on the loop.
CloseRingSock ==
    /\ dupOpen' = dupOpen \ {ringSock}
    /\ ringSock' = 0
    /\ err' = Chk(/\ ~SenderMayClose
                  /\ \A e \in Ent : efd[e] = ringSock /\ ringSock # 0 => busy[e] \cap Threads = {},
                  "loop closes a duplicate a thread may still use")

(***************************************************************************)
(* Top-level loop events: what callbacks, timers and teardown start.      *)
(***************************************************************************)

\* Where pipe_tx_slot lets the loop read the next group.
Slots == IF running /\ (staging \/ inflight < Depth) THEN {Filling} ELSE {}

\* The TUN callback reads a bulk group and offers it (pipe_send).
SendOp ==
    /\ lpc = "top" /\ enabled /\ AnyNew
    /\ \E e \in Slots \cup {NoRun} :
         /\ cur' = [g |-> NextNew, run |-> e]
         /\ err' = Chk(\/ e = NoRun
                       \/ /\ plain[e] = 0 /\ busy[e] \cap Threads = {}
                          /\ staging \/ egrp[e] = {},
                       "the loop reads TUN into an entry in flight")
    /\ Call("s_start", "top")
    /\ UNCHANGED <<entryVars, sockVars, thrVars, tail, inflight, staging, running, enabled,
                   guard, waitVars, fate, rebinds, stops>>

\* The end of the TUN callback publishes the entry being filled.
PublishOp ==
    /\ lpc = "top" /\ staging
    /\ Publish
    /\ UNCHANGED <<sent, sealed, kp, egrp, efd, sockVars, thrVars, lpc, stack, tail,
                   running, enabled, guard, cur, waitVars, envVars>>

\* The crew's idle timer (idle in pipe_tx.c).
IdleOp ==
    /\ lpc = "top" /\ running /\ ~staging
    /\ wtLeft' = inflight /\ wtRetired' = FALSE
    /\ lpc' = "wt" /\ stack' = <<"idle2", "top">>
    /\ UNCHANGED <<entryVars, sockVars, thrVars, tail, inflight, staging, running, enabled,
                   guard, cur, wtOk, wtPoll, progressed, envVars>>

\* A rebind: magic_assert_idle drains, checks holds, then the socket closes.
RebindOp ==
    /\ lpc = "top" /\ rebinds > 0
    /\ lpc' = "pd" /\ stack' = <<"rb2", "top">>
    /\ UNCHANGED <<entryVars, sockVars, thrVars, tail, inflight, staging, running, enabled,
                   guard, cur, waitVars, envVars>>

\* pipe_stop: drain, close the send ring, configure no lanes.
StopOp ==
    /\ lpc = "top" /\ stops > 0
    /\ lpc' = "pd" /\ stack' = <<"sp2", "top">>
    /\ UNCHANGED <<entryVars, sockVars, thrVars, tail, inflight, staging, running, enabled,
                   guard, cur, waitVars, envVars>>

\* pipe_configure with helpers again after a stop.
ConfigureOp ==
    /\ lpc = "top" /\ ~enabled
    /\ enabled' = TRUE
    /\ UNCHANGED <<entryVars, sockVars, thrVars, lpc, stack, tail, inflight, staging, running,
                   guard, cur, waitVars, envVars>>

(***************************************************************************)
(* pipe_send: start, entry_for, send_socket.                              *)
(***************************************************************************)

\* start() runs only once every earlier thread has exited.
SStart ==
    /\ lpc = "s_start"
    /\ IF running
       THEN /\ Goto("s_entry")
            /\ UNCHANGED <<entryVars, sockVars, thrVars, tail, inflight, staging, running,
                           cur, fate, err>>
       ELSE IF ~Settled
       THEN /\ fate' = [fate EXCEPT ![cur.g] = "sync"]
            /\ cur' = [cur EXCEPT !.run = NoRun]
            /\ Return
            /\ UNCHANGED <<entryVars, sockVars, thrVars, tail, inflight, staging, running, err>>
       ELSE /\ plain' = [e \in Ent |-> 0] /\ sealed' = [e \in Ent |-> 0]
            /\ sent' = [e \in Ent |-> 0] /\ kp' = [e \in Ent |-> FALSE]
            /\ egrp' = [e \in Ent |-> {}] /\ efd' = [e \in Ent |-> 0]
            /\ busy' = [e \in Ent |-> {}]
            /\ stop' = FALSE /\ intr' = FALSE /\ intrOpen' = TRUE
            \* start sets ring.socket[] to -1 without closing it
            /\ err' = Chk(ringSock = 0, "a duplicate leaked past its crew")
            /\ ringSock' = 0
            /\ pc' = [t \in Threads |-> "wait"]
            /\ idx' = [t \in Threads |-> IF t = S THEN 0 ELSE t]
            /\ tst' = [t \in Threads |-> "live"]
            /\ tail' = 0 /\ inflight' = 0 /\ staging' = FALSE /\ running' = TRUE
            /\ Goto("s_entry")
            /\ UNCHANGED <<dupOpen, dupGen, nextDup, sockGen, tkey, cur, fate>>
    /\ UNCHANGED <<enabled, guard, waitVars, rebinds, stops>>

\* entry_for: publish the entry being filled, then make room for one.
SEntry ==
    /\ lpc = "s_entry"
    /\ IF staging
       THEN /\ Publish
            /\ UNCHANGED <<lpc, stack, wtLeft, wtOk, wtRetired>>
       ELSE /\ IF inflight < Depth
               THEN /\ wtOk' = TRUE /\ Goto("s_fill") /\ UNCHANGED <<wtLeft, wtRetired>>
               ELSE /\ wtLeft' = 1 /\ wtRetired' = FALSE /\ Call("wt", "s_fill")
                    /\ UNCHANGED wtOk
            /\ UNCHANGED <<plain, busy, inflight, staging>>
    /\ UNCHANGED <<sent, sealed, kp, egrp, efd, sockVars, thrVars, tail, running, enabled,
                   guard, cur, wtPoll, progressed, envVars>>

\* Fill the head entry, duplicating the loop's socket if the ring has none.
\* send_socket compares descriptor numbers, which a rebind may reuse, so a
\* duplicate of an older socket would pass; the model flags it instead.
FillVals(publishNow) ==
    LET d == IF ringSock = 0 THEN nextDup ELSE ringSock
        e == Filling
    IN  /\ ringSock' = d
        /\ dupOpen' = dupOpen \cup {d}
        /\ dupGen' = IF ringSock = 0 THEN [dupGen EXCEPT ![d] = sockGen] ELSE dupGen
        /\ nextDup' = IF ringSock = 0 THEN nextDup + 1 ELSE nextDup
        /\ err' = Chk(/\ busy[e] = {}
                      /\ (ringSock = 0 \/ dupGen[ringSock] = sockGen)
                      /\ ~SenderMayClose,
                      "loop fills an entry a thread holds, or through a stale duplicate")
        /\ kp' = [kp EXCEPT ![e] = TRUE]
        /\ egrp' = [egrp EXCEPT ![e] = {cur.g}]
        /\ efd' = [efd EXCEPT ![e] = d]
        /\ fate' = [fate EXCEPT ![cur.g] = "ring"]
        /\ IF publishNow
           THEN /\ plain' = [plain EXCEPT ![e] = 1] /\ busy' = [busy EXCEPT ![e] = {}]
                /\ inflight' = inflight + 1 /\ staging' = FALSE
           ELSE /\ busy' = [busy EXCEPT ![e] = {Loop}] /\ staging' = TRUE
                /\ UNCHANGED <<plain, inflight>>

SFill ==
    /\ lpc = "s_fill"
    /\ IF ~running \/ ~wtOk
       THEN /\ fate' = [fate EXCEPT ![cur.g] = "sync"]
            /\ UNCHANGED <<entryVars, ringSock, dupOpen, dupGen, nextDup, inflight, staging, err>>
       ELSE \E publishNow \in BOOLEAN : FillVals(publishNow) /\ UNCHANGED <<sent, sealed>>
    /\ cur' = [cur EXCEPT !.run = NoRun]
    /\ Return
    /\ UNCHANGED <<stop, intr, intrOpen, sockGen, thrVars, tail, running, enabled, guard,
                   waitVars, rebinds, stops>>

(***************************************************************************)
(* wait_through: retire up to wtLeft entries within one deadline.         *)
(***************************************************************************)

WT ==
    /\ lpc = "wt"
    /\ IF wtLeft = 0
       THEN /\ wtOk' = TRUE /\ Return
            /\ UNCHANGED <<sent, egrp, tail, inflight, wtLeft, wtRetired, wtPoll, progressed,
                           fate, err>>
       ELSE IF sent[tail] = 1
       THEN /\ Retire /\ wtLeft' = wtLeft - 1 /\ wtRetired' = TRUE
            /\ UNCHANGED <<lpc, stack, wtOk, wtPoll, progressed>>
       ELSE /\ wtPoll' = (pc[S] = "poll") /\ progressed' = FALSE /\ Goto("wt_w")
            /\ UNCHANGED <<sent, egrp, tail, inflight, wtLeft, wtOk, wtRetired, fate, err>>
    /\ UNCHANGED <<plain, sealed, kp, efd, busy, sockVars, thrVars, staging, running, enabled,
                   guard, cur, rebinds, stops>>

\* Blocked in retire(remaining): the entry is sent, or the deadline passes.
WTWait ==
    /\ lpc = "wt_w"
    /\ \/ /\ Retire /\ wtLeft' = wtLeft - 1 /\ wtRetired' = TRUE /\ Goto("wt")
          /\ UNCHANGED <<wtOk>>
       \/ /\ sent[tail] = 0
          /\ IF wtPoll \/ wtRetired \/ progressed
             THEN wtOk' = FALSE /\ Return      \* backpressure: the caller falls back
             ELSE Call("st1", "wt_ab") /\ UNCHANGED wtOk \* a stall: abandon
          /\ UNCHANGED <<sent, egrp, tail, inflight, wtLeft, wtRetired, fate, err>>
    /\ UNCHANGED <<plain, sealed, kp, efd, busy, sockVars, thrVars, staging, running, enabled,
                   guard, cur, wtPoll, progressed, rebinds, stops>>

WTAbandoned ==
    /\ lpc = "wt_ab"
    /\ wtOk' = TRUE /\ Return
    /\ UNCHANGED <<entryVars, sockVars, thrVars, tail, inflight, staging, running, enabled,
                   guard, cur, wtLeft, wtRetired, wtPoll, progressed, envVars>>

Idle2 ==
    /\ lpc = "idle2"
    /\ IF wtOk THEN Goto("txc") ELSE Return
    /\ UNCHANGED <<entryVars, sockVars, thrVars, tail, inflight, staging, running, enabled,
                   guard, cur, waitVars, envVars>>

(***************************************************************************)
(* stop_threads: also abandon() when a deadline passed.                   *)
(***************************************************************************)

St1 ==
    /\ lpc = "st1"
    /\ stop' = TRUE /\ intr' = TRUE
    /\ kp' = [e \in Ent |-> FALSE]          \* wipe each unclaimed key
    /\ plain' = [e \in Ent |-> 1] /\ sealed' = [e \in Ent |-> 1]
    /\ fate' = [g \in G |-> IF fate[g] = "ring" THEN "dropped" ELSE fate[g]]
    /\ err' = Chk(\A e \in Ent : kp[e] => busy[e] \cap Threads = {},
                  "loop wipes a key a lane is using")
    /\ Goto("st_j")
    /\ UNCHANGED <<sent, egrp, efd, busy, intrOpen, ringSock, dupOpen, dupGen, nextDup, sockGen,
                   thrVars, tail, inflight, staging, running, enabled, guard, cur, waitVars,
                   rebinds, stops>>

\* Join each thread within PIPE_JOIN_MS, or leave it stranded.
StJoin ==
    /\ lpc = "st_j"
    /\ \E t \in Threads :
         /\ tst[t] = "live"
         /\ tst' = [tst EXCEPT ![t] = IF pc[t] = "gone" THEN "none" ELSE "stranded"]
    /\ UNCHANGED <<entryVars, sockVars, pc, idx, tkey, loopVars, waitVars, envVars>>

St3 ==
    /\ lpc = "st_j" /\ \A t \in Threads : tst[t] # "live"
    /\ intrOpen' = IF tst[S] = "none" THEN FALSE ELSE intrOpen
    /\ busy' = [e \in Ent |-> busy[e] \ {Loop}]
    /\ tail' = 0 /\ inflight' = 0 /\ staging' = FALSE /\ running' = FALSE
    /\ Return
    /\ UNCHANGED <<plain, sealed, sent, kp, egrp, efd, stop, intr, ringSock, dupOpen, dupGen,
                   nextDup, sockGen, thrVars, enabled, guard, cur, waitVars, envVars>>

(***************************************************************************)
(* pipe_tx_drain, pipe_tx_close and pipe_drain.                            *)
(***************************************************************************)

Dr ==
    /\ lpc = "dr"
    /\ IF ~running
       THEN Return /\ UNCHANGED <<intr, ringSock, dupOpen, err>>
       ELSE IF staging \/ inflight > 0
       THEN intr' = TRUE /\ Goto("dr_pub") /\ UNCHANGED <<ringSock, dupOpen, err>>
       ELSE CloseRingSock /\ Return /\ UNCHANGED intr
    /\ UNCHANGED <<entryVars, stop, intrOpen, dupGen, nextDup, sockGen, thrVars, tail, inflight,
                   staging, running, enabled, guard, cur, waitVars, fate, rebinds, stops>>

DrPub ==
    /\ lpc = "dr_pub"
    /\ IF staging THEN Publish ELSE UNCHANGED <<plain, busy, inflight, staging>>
    /\ Goto("dr_r")
    /\ UNCHANGED <<sent, sealed, kp, egrp, efd, sockVars, thrVars, tail, running, enabled,
                   guard, cur, waitVars, envVars>>

\* retire(PIPE_GROUP_MS) until the ring is empty, or abandon.
DrRetire ==
    /\ lpc = "dr_r"
    /\ IF inflight = 0
       THEN /\ intr' = FALSE /\ CloseRingSock /\ Return
            /\ UNCHANGED <<sent, egrp, tail, inflight, fate>>
       ELSE \/ Retire /\ UNCHANGED <<intr, ringSock, dupOpen, lpc, stack>>
            \/ /\ sent[tail] = 0 /\ Goto("st1")
               /\ UNCHANGED <<sent, egrp, tail, inflight, intr, ringSock, dupOpen, fate, err>>
    /\ UNCHANGED <<plain, sealed, kp, efd, busy, stop, intrOpen, dupGen, nextDup, sockGen,
                   thrVars, staging, running, enabled, guard, cur, waitVars, rebinds, stops>>

Txc ==
    /\ lpc = "txc"
    /\ Call("dr", "txc2")
    /\ UNCHANGED <<entryVars, sockVars, thrVars, tail, inflight, staging, running, enabled,
                   guard, cur, waitVars, envVars>>

Txc2 ==
    /\ lpc = "txc2"
    /\ IF running THEN Call("st1", "txc3") ELSE Goto("txc3")
    /\ UNCHANGED <<entryVars, sockVars, thrVars, tail, inflight, staging, running, enabled,
                   guard, cur, waitVars, envVars>>

\* The ring's pages go back to Linux (pages_idle_stop) once its threads have exited.
Txc3 ==
    /\ lpc = "txc3"
    /\ err' = Chk(Settled => cur.run = NoRun,
                  "the ring's pages go back while the loop still reads a group from them")
    /\ Return
    /\ UNCHANGED <<entryVars, sockVars, thrVars, tail, inflight, staging, running, enabled,
                   guard, cur, waitVars, fate, rebinds, stops>>

\* pipe_drain: pipe_enter aborts if a drain starts inside a drain, retire or stream end.
Pd ==
    /\ lpc = "pd"
    /\ err' = Chk(guard = {}, "pipe_enter aborts: a drain inside pipeline work")
    /\ guard' = guard \cup {"drain"}
    /\ Call("dr", "pd2")
    /\ UNCHANGED <<entryVars, sockVars, thrVars, tail, inflight, staging, running, enabled, cur,
                   waitVars, fate, rebinds, stops>>

\* pipe_rx_close hands received packets to WireGuard, whose replies may queue a group.
Pd2 ==
    /\ lpc = "pd2"
    /\ \/ /\ enabled /\ AnyNew /\ cur' = [g |-> NextNew, run |-> NoRun]
          /\ lpc' = "s_start" /\ stack' = <<"pd3">> \o stack
       \/ Goto("pd3") /\ UNCHANGED cur
    /\ UNCHANGED <<entryVars, sockVars, thrVars, tail, inflight, staging, running, enabled,
                   guard, waitVars, envVars>>

Pd3 ==
    /\ lpc = "pd3"
    /\ Call("dr", "pd4")
    /\ UNCHANGED <<entryVars, sockVars, thrVars, tail, inflight, staging, running, enabled,
                   guard, cur, waitVars, envVars>>

Pd4 ==
    /\ lpc = "pd4"
    /\ guard' = guard \ {"drain"}
    /\ Return
    /\ UNCHANGED <<entryVars, sockVars, thrVars, tail, inflight, staging, running, enabled,
                   cur, waitVars, envVars>>

\* magic_assert_idle aborts if the pipeline still holds the socket; then rebind.
Rb2 ==
    /\ lpc = "rb2"
    /\ err' = Chk(~(running /\ (inflight > 0 \/ staging)),
                  "magic_assert_idle aborts: the pipeline holds the socket")
    /\ sockGen' = sockGen + 1 /\ rebinds' = rebinds - 1
    /\ Return
    /\ UNCHANGED <<entryVars, stop, intr, intrOpen, ringSock, dupOpen, dupGen, nextDup, thrVars,
                   tail, inflight, staging, running, enabled, guard, cur, waitVars, fate,
                   stops>>

Sp2 ==
    /\ lpc = "sp2"
    /\ Call("txc", "sp3")
    /\ UNCHANGED <<entryVars, sockVars, thrVars, tail, inflight, staging, running, enabled,
                   guard, cur, waitVars, envVars>>

Sp3 ==
    /\ lpc = "sp3"
    /\ enabled' = FALSE /\ stops' = stops - 1
    /\ Return
    /\ UNCHANGED <<entryVars, sockVars, thrVars, tail, inflight, staging, running, guard, cur,
                   waitVars, fate, rebinds, err>>

LoopInternal ==
    \/ SStart \/ SEntry \/ SFill \/ WT \/ WTWait \/ WTAbandoned \/ Idle2
    \/ St1 \/ StJoin \/ St3 \/ Dr \/ DrPub \/ DrRetire \/ Txc \/ Txc2 \/ Txc3
    \/ Pd \/ Pd2 \/ Pd3 \/ Pd4 \/ Rb2 \/ Sp2 \/ Sp3

(***************************************************************************)
(* Lanes: pipe_tx_seal.                                                    *)
(***************************************************************************)

LaneWait(t) ==
    /\ pc[t] = "wait" /\ plain[idx[t]] = 1
    /\ plain' = [plain EXCEPT ![idx[t]] = 0]
    /\ pc' = [pc EXCEPT ![t] = "claim"]
    /\ UNCHANGED <<sealed, sent, kp, egrp, efd, busy, sockVars, idx, tkey, tst, loopVars,
                   waitVars, envVars>>

\* Break on stop (an atomic load) ...
LaneStop(t) ==
    /\ pc[t] = "claim"
    /\ pc' = [pc EXCEPT ![t] = IF stop THEN "exit" ELSE "take"]
    /\ UNCHANGED <<entryVars, sockVars, idx, tkey, tst, loopVars, waitVars, envVars>>

\* ... or when shutdown took the key first (atomic_exchange of key_pending).
LaneTake(t) ==
    LET e == idx[t] IN
    /\ pc[t] = "take"
    /\ IF ~kp[e]
       THEN pc' = [pc EXCEPT ![t] = "exit"] /\ UNCHANGED <<kp, busy, tkey, err>>
       ELSE /\ kp' = [kp EXCEPT ![e] = FALSE] /\ tkey' = [tkey EXCEPT ![t] = TRUE]
            /\ err' = Chk(kp[e] /\ busy[e] = {},
                          "a lane takes a wiped key, or seals an entry someone else holds")
            /\ busy' = [busy EXCEPT ![e] = @ \cup {t}]
            /\ pc' = [pc EXCEPT ![t] = "seal"]
    /\ UNCHANGED <<plain, sealed, sent, egrp, efd, sockVars, idx, tst, loopVars, waitVars,
                   fate, rebinds, stops>>

\* Seal, wipe the key copy, ring sealed, move to the lane's next entry.
LaneSeal(t) ==
    LET e == idx[t] IN
    /\ pc[t] = "seal"
    /\ tkey' = [tkey EXCEPT ![t] = FALSE]
    /\ sealed' = [sealed EXCEPT ![e] = 1]
    /\ busy' = [busy EXCEPT ![e] = @ \ {t}]
    /\ idx' = [idx EXCEPT ![t] = (e + Lanes) % Depth]
    /\ pc' = [pc EXCEPT ![t] = "wait"]
    /\ UNCHANGED <<plain, sent, kp, egrp, efd, sockVars, tst, loopVars, waitVars, envVars>>

ThreadExit(t) ==
    /\ pc[t] = "exit" /\ t # S
    /\ pc' = [pc EXCEPT ![t] = "gone"]
    /\ UNCHANGED <<entryVars, sockVars, idx, tkey, tst, loopVars, waitVars, envVars>>

(***************************************************************************)
(* The sender: pipe_tx_send.                                               *)
(***************************************************************************)

SendWait ==
    /\ pc[S] = "wait" /\ sealed[idx[S]] = 1
    /\ sealed' = [sealed EXCEPT ![idx[S]] = 0]
    /\ pc' = [pc EXCEPT ![S] = "check"]
    /\ UNCHANGED <<plain, sent, kp, egrp, efd, busy, sockVars, idx, tkey, tst, loopVars,
                   waitVars, envVars>>

SendCheck ==
    LET e == idx[S] IN
    /\ pc[S] = "check"
    /\ IF stop
       THEN pc' = [pc EXCEPT ![S] = "exit"] /\ UNCHANGED <<busy, err>>
       ELSE /\ err' = Chk(busy[e] = {}, "the sender sends an entry someone else holds")
            /\ busy' = [busy EXCEPT ![e] = @ \cup {S}]
            /\ pc' = [pc EXCEPT ![S] = "send"]
    /\ UNCHANGED <<plain, sealed, sent, kp, egrp, efd, sockVars, idx, tkey, tst, loopVars,
                   waitVars, fate, rebinds, stops>>

SendUseOk ==
    LET d == efd[idx[S]] IN
    /\ d \in dupOpen
    /\ tst[S] = "stranded" \/ dupGen[d] = sockGen

\* The whole entry goes out.
SendAll ==
    LET e == idx[S] IN
    /\ pc[S] = "send" /\ ~stop
    /\ err' = Chk(SendUseOk, "the sender uses a closed duplicate, or a live one an old socket")
    /\ progressed' = TRUE
    /\ pc' = [pc EXCEPT ![S] = "ring"]
    /\ UNCHANGED <<entryVars, sockVars, idx, tkey, tst, loopVars, wtLeft, wtOk, wtRetired,
                   wtPoll, fate, rebinds, stops>>

\* EAGAIN: poll the socket and the interrupt eventfd.
SendBlock ==
    /\ pc[S] = "send" /\ ~stop
    /\ err' = Chk(SendUseOk /\ intrOpen, "the sender polls a closed descriptor")
    /\ progressed' = TRUE
    /\ pc' = [pc EXCEPT ![S] = "poll"]
    /\ UNCHANGED <<entryVars, sockVars, idx, tkey, tst, loopVars, wtLeft, wtOk, wtRetired,
                   wtPoll, fate, rebinds, stops>>

\* Stop seen, or a send error: the entry is done, partly or not sent.
SendGiveUp ==
    /\ pc[S] = "send"
    /\ pc' = [pc EXCEPT ![S] = "ring"]
    /\ UNCHANGED <<entryVars, sockVars, idx, tkey, tst, loopVars, waitVars, envVars>>

\* The interrupt ends the poll (ECANCELED), or the socket has room again.
SendPoll ==
    /\ pc[S] = "poll"
    /\ err' = Chk(intrOpen, "the sender polls a closed interrupt eventfd")
    /\ progressed' = TRUE
    /\ \/ intr /\ pc' = [pc EXCEPT ![S] = "ring"]
       \/ pc' = [pc EXCEPT ![S] = "send"]
    /\ UNCHANGED <<entryVars, sockVars, idx, tkey, tst, loopVars, wtLeft, wtOk, wtRetired,
                   wtPoll, fate, rebinds, stops>>

SendRing ==
    LET e == idx[S] IN
    /\ pc[S] = "ring"
    /\ sent' = [sent EXCEPT ![e] = 1]
    /\ busy' = [busy EXCEPT ![e] = @ \ {S}]
    /\ idx' = [idx EXCEPT ![S] = (e + 1) % Depth]
    /\ pc' = [pc EXCEPT ![S] = "wait"]
    /\ UNCHANGED <<plain, sealed, kp, egrp, efd, sockVars, tkey, tst, loopVars, waitVars,
                   envVars>>

\* On exit the sender closes ring.socket itself (pipe_tx_close_sockets).
SendExit ==
    /\ pc[S] = "exit"
    /\ dupOpen' = dupOpen \ {ringSock} /\ ringSock' = 0
    /\ pc' = [pc EXCEPT ![S] = "gone"]
    /\ UNCHANGED <<entryVars, stop, intr, intrOpen, dupGen, nextDup, sockGen, idx, tkey, tst,
                   loopVars, waitVars, envVars>>

LaneStep(t) == LaneWait(t) \/ LaneStop(t) \/ LaneTake(t) \/ LaneSeal(t) \/ ThreadExit(t)
SenderStep == SendWait \/ SendCheck \/ SendAll \/ SendBlock \/ SendGiveUp \/ SendPoll
              \/ SendRing \/ SendExit

Next ==
    \/ SendOp \/ PublishOp \/ IdleOp \/ RebindOp \/ StopOp \/ ConfigureOp
    \/ LoopInternal
    \/ \E t \in 0..(Lanes - 1) : LaneStep(t)
    \/ SenderStep

(* The loop keeps running its own steps and its idle timer fires; threads
   that can step do; a socket that keeps refusing sends eventually takes one. *)
Fairness ==
    /\ WF_vars(LoopInternal)
    /\ WF_vars(IdleOp \/ PublishOp)
    /\ \A t \in 0..(Lanes - 1) : WF_vars(LaneStep(t))
    /\ WF_vars(SenderStep)
    /\ SF_vars(SendAll)

Spec == Init /\ [][Next]_vars /\ Fairness

(***************************************************************************)
(* Properties                                                              *)
(***************************************************************************)

TypeOK ==
    /\ tail \in Ent /\ inflight \in 0..Depth /\ cur \in [g : G, run : 0..Depth]
    /\ inflight + (IF staging THEN 1 ELSE 0) <= Depth
    /\ \A t \in Threads : pc[t] \in {"gone", "wait", "claim", "seal", "check", "send", "poll",
                                     "ring", "exit", "take"}
    /\ \A t \in Threads : tst[t] \in {"none", "live", "stranded"}
    /\ ringSock \in 0..Groups /\ dupOpen \subseteq Dups

\* Every check the actions make: exclusive entry access, live descriptors,
\* no drain inside pipeline work, magic_assert_idle never aborts.
NoError == err = None

\* Once the ring is down and every thread has exited, no key copy and no
\* duplicate survives.
Quiet == ~running /\ \A t \in Threads : pc[t] = "gone"
NothingLeftWhenQuiet ==
    Quiet => /\ \A e \in Ent : ~kp[e]
             /\ \A t \in Threads : ~tkey[t]
             /\ dupOpen = {}

\* A group leaves the ring only as retired (accounted by magic_pipe_sent) or
\* dropped when its crew was abandoned or stopped.
GroupsAccounted == \A g \in G : fate[g] = "ring" ~> fate[g] \in {"sent", "dropped"}

\* A stranded thread eventually exits, so the ring can start again.
StrandedExit == \A t \in Threads : tst[t] = "stranded" ~> pc[t] = "gone"
=============================================================================
