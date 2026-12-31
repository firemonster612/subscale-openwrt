------------------------------- MODULE PipeRx -------------------------------
(* The bulk pipeline's receive ring: src/pipe/pipe_rx.c (the loop's side),
   src/pipe/pipe_rx_thread.c (reader and lanes), src/pipe/pipe_crew.c, and the
   keypair and socket events that reach it through wg_lease_forget and
   magic_assert_idle. docs/formal/README.md says what this proves.

   A train is one UDP GRO train from the stream's peer, sealed with one key.
   WireGuard is reduced to its keypairs: which are live, which is current,
   and promotion of the next keypair when a packet under it authenticates.
   Every wait with a deadline may time out at any moment. *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    Depth,   \* PIPE_RX_DEPTH
    Lanes,   \* cipher lanes
    Trains,  \* trains the peer sends
    Keys,    \* keypairs the peer uses in turn (rekeys + 1)
    Rebinds, \* magicsock rebinds
    Stops    \* pipe_stop calls

ASSUME /\ Depth \in 1..8 /\ Lanes \in 1..2 /\ Depth % Lanes = 0
       /\ Trains \in 1..6 /\ Keys \in 1..3 /\ Rebinds \in 0..2 /\ Stops \in 0..2

Ent     == 0..(Depth - 1)
R       == Lanes            \* the reader, the ring's ordered thread
Threads == 0..Lanes
LaneIds == 0..(Lanes - 1)
Loop    == Lanes + 1
T       == 1..Trains
K       == 1..Keys
None    == "none"
\* fates of a train
Terminal == {"pipe", "sync", "rejected", "dropped", "stolen", "closed"}

VARIABLES
    space, ready, opened,   \* bells per entry
    etr,     \* the train an entry holds, 0 for none
    elast,   \* the reader's end marker
    epk,     \* classified as the stream's (packets > 0)
    eok,     \* a lane opened it with the train's own key
    busy,
    ringRecv, ringKey,      \* the stream's receiver and key copy in the ring, 0 wiped
    go, stopRead, quit, seed, intr, notified, readyEv, evOpen,
    fdOpen, fdGen,          \* ring.fd, the reader's duplicate, and its socket
    pc, idx, lkey, tst, rtrain,
    lpc, stack, stream, tl, ns, nh, marked, handing, crewUp, lease, nextRecv,
    lent, enabled, guard, esD, fk,
    wgLive, wgCur, peerKey,
    queue, sockGen,
    fate, tkey, arrived, rebinds, stops, abandons, stolen, forgotten, err

entryVars == <<space, ready, opened, etr, elast, epk, eok, busy>>
ringVars  == <<ringRecv, ringKey, go, stopRead, quit, seed, intr, notified, readyEv, evOpen,
               fdOpen, fdGen>>
thrVars   == <<pc, idx, lkey, tst, rtrain>>
loopVars  == <<lpc, stack, stream, tl, ns, nh, marked, handing, crewUp, lease, nextRecv,
               lent, enabled, guard, esD, fk>>
wgVars    == <<wgLive, wgCur, peerKey>>
sockVars  == <<queue, sockGen>>
envVars   == <<fate, tkey, arrived, rebinds, stops, abandons, stolen, forgotten, err>>
vars == <<entryVars, ringVars, thrVars, loopVars, wgVars, sockVars, envVars>>

Chk(ok, msg) == IF err # None \/ ok THEN err ELSE msg
E(i) == (tl + i) % Depth            \* the entry i past the loop's tail
SeenE == E(ns)
HeadE == E(nh)                      \* the reader's next entry
Settled == \A t \in Threads : tst[t] # "stranded" \/ pc[t] = "gone"
HandedAll == stream = "ending" /\ ns = 0 /\ (marked \/ ~crewUp)
\* wg_lease_receive: the current keypair, still live.
Receivable(k) == k = wgCur /\ k \in wgLive
\* WireGuard takes a train opened with key k: k must be its keypair and live.
Accepts(t, k) == k = tkey[t] /\ k \in wgLive
Promote(t, k) == IF Accepts(t, k) /\ k > wgCur THEN k ELSE wgCur

Init ==
    /\ space = [e \in Ent |-> 1] /\ ready = [e \in Ent |-> 0] /\ opened = [e \in Ent |-> 0]
    /\ etr = [e \in Ent |-> 0] /\ elast = [e \in Ent |-> FALSE]
    /\ epk = [e \in Ent |-> FALSE] /\ eok = [e \in Ent |-> FALSE]
    /\ busy = [e \in Ent |-> {}]
    /\ ringRecv = 0 /\ ringKey = 0 /\ go = 0 /\ stopRead = FALSE /\ quit = FALSE
    /\ seed = FALSE /\ intr = FALSE /\ notified = FALSE /\ readyEv = FALSE /\ evOpen = FALSE
    /\ fdOpen = FALSE /\ fdGen = 0
    /\ pc = [t \in Threads |-> "gone"] /\ idx = [t \in Threads |-> 0]
    /\ lkey = [t \in Threads |-> 0] /\ tst = [t \in Threads |-> "none"] /\ rtrain = 0
    /\ lpc = "top" /\ stack = <<>> /\ stream = "none" /\ tl = 0 /\ ns = 0 /\ nh = 0
    /\ marked = FALSE /\ handing = FALSE /\ crewUp = FALSE /\ lease = 0 /\ nextRecv = 0
    /\ lent = FALSE /\ enabled = TRUE /\ guard = {} /\ esD = TRUE /\ fk = 0
    /\ wgLive = {1} /\ wgCur = 1 /\ peerKey = 1
    /\ queue = <<>> /\ sockGen = 0
    /\ fate = [t \in T |-> "new"] /\ tkey = [t \in T |-> 0] /\ arrived = 0
    /\ rebinds = Rebinds /\ stops = Stops /\ abandons = 0 /\ stolen = 0
    /\ forgotten = {} /\ err = None

\* Procedure calls: a frame keeps the return point and end_stream's argument.
Call(p, ret) == lpc' = p /\ stack' = <<[pc |-> ret, d |-> esD]>> \o stack /\ esD' = esD
Return == lpc' = Head(stack).pc /\ esD' = Head(stack).d /\ stack' = Tail(stack)
Goto(p) == lpc' = p /\ UNCHANGED <<stack, esD>>

(***************************************************************************)
(* The peer and the kernel.                                                *)
(***************************************************************************)

Arrive ==
    /\ arrived < Trains
    /\ arrived' = arrived + 1
    /\ tkey' = [tkey EXCEPT ![arrived + 1] = peerKey]
    /\ fate' = [fate EXCEPT ![arrived + 1] = "queued"]
    /\ queue' = Append(queue, arrived + 1)
    /\ UNCHANGED <<entryVars, ringVars, thrVars, loopVars, wgVars, sockGen, rebinds, stops,
                   abandons, stolen, forgotten, err>>

\* The peer rekeys: WireGuard holds the next keypair and the peer seals with it.
PeerRekey ==
    /\ peerKey < Keys
    /\ peerKey' = peerKey + 1 /\ wgLive' = wgLive \cup {peerKey + 1}
    /\ UNCHANGED <<entryVars, ringVars, thrVars, loopVars, wgCur, sockVars, envVars>>

(***************************************************************************)
(* Loop events.                                                            *)
(***************************************************************************)

\* The loop reads a train from its own socket: pipe_receive starts a stream with
\* it, or it goes through WireGuard on the loop (the synchronous path).
LoopRead ==
    LET t == Head(queue) IN
    /\ lpc = "top" /\ ~lent /\ queue # <<>>
    /\ queue' = Tail(queue)
    /\ IF /\ enabled /\ stream = "none" /\ (crewUp \/ Settled)
          /\ Receivable(tkey[t])
       THEN \* crew_start when no crew runs, then the duplicate, lend, start_stream
            LET e == IF crewUp THEN tl ELSE 0 IN
            /\ err' = Chk(/\ ~fdOpen
                          /\ crewUp => (/\ ns = 0 /\ nh = 0 /\ busy[e] = {}
                                         /\ space[e] = 1 /\ pc[R] = "wait"),
                          "a stream starts on a ring that is still busy")
            /\ IF crewUp
               THEN UNCHANGED <<space, ready, opened, pc, idx, tst, tl, ns, nh, quit, notified,
                                readyEv, evOpen, intr>>
               ELSE /\ space' = [i \in Ent |-> 1] /\ ready' = [i \in Ent |-> 0]
                    /\ opened' = [i \in Ent |-> 0]
                    /\ pc' = [i \in Threads |-> "wait"] /\ idx' = [i \in Threads |-> i % Depth]
                    /\ tst' = [i \in Threads |-> "live"]
                    /\ tl' = 0 /\ ns' = 0 /\ nh' = 0
                    /\ quit' = FALSE /\ notified' = FALSE /\ readyEv' = FALSE
                    /\ evOpen' = TRUE /\ intr' = FALSE
            /\ etr' = [etr EXCEPT ![e] = t] /\ elast' = [elast EXCEPT ![e] = FALSE]
            /\ seed' = TRUE
            /\ fdOpen' = TRUE /\ fdGen' = sockGen /\ lent' = TRUE
            /\ fate' = [fate EXCEPT ![t] = "ring"]
            /\ stream' = "reading" /\ lease' = tkey[t] /\ crewUp' = TRUE
            \* resume_reading
            /\ ringRecv' = tkey[t] /\ ringKey' = tkey[t] /\ nextRecv' = 0 /\ marked' = FALSE
            /\ stopRead' = FALSE /\ go' = 1
            /\ UNCHANGED <<epk, eok, busy, lkey, rtrain, wgVars>>
       ELSE /\ fate' = [fate EXCEPT ![t] = IF Accepts(t, tkey[t]) THEN "sync" ELSE "rejected"]
            /\ wgCur' = Promote(t, tkey[t])
            /\ UNCHANGED <<entryVars, ringVars, thrVars, stream, tl, ns, nh, marked, crewUp,
                           lease, nextRecv, lent, wgLive, peerKey, err>>
    /\ UNCHANGED <<lpc, stack, handing, enabled, guard, esD, fk, sockGen, tkey, arrived,
                   rebinds, stops, abandons, stolen, forgotten>>

\* The ready eventfd fired: dispatch.
DispatchOp ==
    /\ lpc = "top" /\ readyEv /\ crewUp
    /\ readyEv' = FALSE /\ notified' = FALSE /\ handing' = TRUE
    /\ Call("d1", "top")
    /\ UNCHANGED <<entryVars, ringRecv, ringKey, go, stopRead, quit, seed, intr, evOpen, fdOpen,
                   fdGen, thrVars, stream, tl, ns, nh, marked, crewUp, lease, nextRecv, lent,
                   enabled, guard, fk, wgVars, sockVars, envVars>>

\* The crew's idle timer.
IdleOp ==
    /\ lpc = "top" /\ (crewUp \/ stream # "none")
    /\ IF stream = "none" THEN Call("cs", "top") ELSE (esD' = TRUE /\ lpc' = "es"
                                                      /\ stack' = <<[pc |-> "top", d |-> esD]>>)
    /\ UNCHANGED <<entryVars, ringVars, thrVars, stream, tl, ns, nh, marked, handing, crewUp,
                   lease, nextRecv, lent, enabled, guard, fk, wgVars, sockVars, envVars>>

\* WireGuard wipes keypair k (expiry, session release): wg_lease_forget first.
ForgetOp ==
    /\ lpc = "top"
    /\ \E k \in wgLive : fk' = k
    /\ Call("fg", "top")
    /\ UNCHANGED <<entryVars, ringVars, thrVars, stream, tl, ns, nh, marked, handing, crewUp,
                   lease, nextRecv, lent, enabled, guard, wgVars, sockVars, envVars>>

\* Rebind: magic_assert_idle (pipe_drain, then the holds check), close, reopen.
RebindOp ==
    /\ lpc = "top" /\ rebinds > 0
    /\ lpc' = "pd" /\ esD' = esD
    /\ stack' = <<[pc |-> "rb2", d |-> esD], [pc |-> "top", d |-> esD]>>
    /\ UNCHANGED <<entryVars, ringVars, thrVars, stream, tl, ns, nh, marked, handing, crewUp,
                   lease, nextRecv, lent, enabled, guard, fk, wgVars, sockVars, envVars>>

StopOp ==
    /\ lpc = "top" /\ stops > 0
    /\ lpc' = "pd" /\ esD' = esD
    /\ stack' = <<[pc |-> "sp2", d |-> esD], [pc |-> "top", d |-> esD]>>
    /\ UNCHANGED <<entryVars, ringVars, thrVars, stream, tl, ns, nh, marked, handing, crewUp,
                   lease, nextRecv, lent, enabled, guard, fk, wgVars, sockVars, envVars>>

ConfigureOp ==
    /\ lpc = "top" /\ ~enabled
    /\ enabled' = TRUE
    /\ UNCHANGED <<entryVars, ringVars, thrVars, lpc, stack, stream, tl, ns, nh, marked,
                   handing, crewUp, lease, nextRecv, lent, guard, esD, fk, wgVars, sockVars,
                   envVars>>

(***************************************************************************)
(* see, hand_over, and the dispatch loop.                                  *)
(***************************************************************************)

\* see: the entry at seen opened; note it, and whether it was the last.
See ==
    /\ crewUp /\ ns < Depth /\ opened[SeenE] = 1
    /\ opened' = [opened EXCEPT ![SeenE] = 0]
    /\ ns' = ns + 1
    /\ marked' = (marked \/ elast[SeenE])
    /\ err' = Chk(busy[SeenE] = {}, "the loop reads an entry a thread holds")

\* hand_over: give entry tail to WireGuard (deliver) or drop it, then ring space.
\* A train the reader classified as not the stream's goes through fallback, and
\* notice_rekey may then ask the reader to stop at a marker for the next key.
HandOverVals(deliver) ==
    LET e == tl
        t == etr[tl]
        pipe == deliver /\ epk[e]
        fallback == deliver /\ ~epk[e] /\ ~elast[e] /\ t # 0
        okPipe == pipe /\ eok[e] /\ Accepts(t, lease)
        k2 == IF fallback THEN Promote(t, tkey[t]) ELSE wgCur
    IN
    /\ tl' = (tl + 1) % Depth /\ ns' = ns - 1 /\ nh' = nh - 1
    /\ space' = [space EXCEPT ![e] = 1]
    /\ etr' = [etr EXCEPT ![e] = 0]
    /\ err' = Chk(busy[e] = {}, "the loop hands over an entry a thread holds")
    /\ fate' = IF t = 0 THEN fate
               ELSE [fate EXCEPT ![t] =
                       IF pipe THEN (IF okPipe THEN "pipe" ELSE "rejected")
                       ELSE IF fallback THEN (IF Accepts(t, tkey[t]) THEN "sync" ELSE "rejected")
                       ELSE "dropped"]
    /\ wgCur' = k2
    /\ LET rk == /\ fallback /\ stream = "reading" /\ nextRecv = 0 /\ tkey[t] # lease
                 /\ tkey[t] = k2 /\ tkey[t] \in wgLive
       IN /\ nextRecv' = IF rk THEN tkey[t] ELSE nextRecv
          /\ stopRead' = (stopRead \/ rk)
          /\ intr' = (intr \/ rk)

D1 ==
    /\ lpc = "d1"
    /\ \/ /\ ns > 0
          /\ HandOverVals(TRUE)
          /\ \/ Goto("d1") /\ UNCHANGED fk
             \* WireGuard's callbacks for this packet wipe the stream's keypair
             \/ /\ lease \in wgLive /\ fk' = lease /\ Call("fg", "d1")
          /\ UNCHANGED <<ready, opened, elast, epk, eok, busy, ringRecv, ringKey, go, quit, seed,
                         notified, readyEv, evOpen, fdOpen, fdGen, marked>>
       \/ /\ ns = 0 /\ See
          /\ UNCHANGED <<space, ready, etr, elast, epk, eok, busy, tl, nh, fate, wgCur,
                         nextRecv, stopRead, intr, fk, lpc, stack, esD, ringRecv, ringKey, go,
                         quit, seed, notified, readyEv, evOpen, fdOpen, fdGen>>
       \/ /\ ns = 0 /\ ~(crewUp /\ opened[SeenE] = 1)
          /\ Goto("d2")
          /\ UNCHANGED <<entryVars, ringVars, tl, ns, nh, marked, fate, wgCur, nextRecv, fk, err>>
    /\ UNCHANGED <<thrVars, stream, handing, crewUp, lease, lent, enabled, guard, wgLive,
                   peerKey, sockVars, tkey, arrived, rebinds, stops, abandons, stolen, forgotten>>

\* After the hand-over: end the stream, switch to the next key, or finish.
D2 ==
    /\ lpc = "d2"
    /\ handing' = FALSE
    /\ LET resume == /\ stream = "reading" /\ marked /\ nextRecv # 0
                     /\ nextRecv \in wgLive /\ Receivable(nextRecv)
       IN IF (stream = "reading" /\ marked /\ ~resume) \/ (stream = "ending" /\ ~crewUp)
          THEN /\ esD' = TRUE /\ lpc' = "es" /\ stack' = <<[pc |-> "d3", d |-> esD]>> \o stack
               /\ UNCHANGED <<ringRecv, ringKey, lease, nextRecv, marked, stopRead, go, fdOpen,
                              stream, err>>
          ELSE IF resume
          THEN \* resume_with_new_key: the marker entry was handed over (ns = 0)
               /\ err' = Chk(ns = 0, "the stream switches keys before handing over its marker")
               /\ lease' = nextRecv /\ ringRecv' = nextRecv /\ ringKey' = nextRecv
               /\ nextRecv' = 0 /\ marked' = FALSE /\ stopRead' = FALSE /\ go' = 1
               /\ Goto("d3") /\ UNCHANGED <<fdOpen, stream>>
          ELSE IF HandedAll
          THEN \* finish
               /\ err' = Chk(~(crewUp /\ pc[R] \in {"read", "poll"}),
                             "the loop closes the reader's duplicate while it reads")
               /\ fdOpen' = IF crewUp THEN FALSE ELSE fdOpen
               /\ ringKey' = 0 /\ lease' = 0 /\ nextRecv' = 0 /\ stream' = "none"
               /\ Goto("d3") /\ UNCHANGED <<ringRecv, marked, stopRead, go>>
          ELSE Goto("d3") /\ UNCHANGED <<ringRecv, ringKey, lease, nextRecv, marked, stopRead,
                                         go, fdOpen, stream, err>>
    /\ UNCHANGED <<entryVars, quit, seed, intr, notified, readyEv, evOpen, fdGen, thrVars, tl,
                   ns, nh, crewUp, lent, enabled, guard, fk, wgVars, sockVars, fate, tkey,
                   arrived, rebinds, stops, abandons, stolen, forgotten>>

\* Ring the ready eventfd again if more is waiting.
D3 ==
    /\ lpc = "d3"
    /\ LET more == crewUp /\ (ns > 0 \/ opened[SeenE] = 1) IN
       /\ notified' = (notified \/ more)
       /\ readyEv' = (readyEv \/ (more /\ ~notified))
       /\ err' = Chk(~(more /\ ~notified) \/ evOpen, "the loop signals a closed eventfd")
    /\ Return
    /\ UNCHANGED <<entryVars, ringRecv, ringKey, go, stopRead, quit, seed, intr, evOpen, fdOpen,
                   fdGen, thrVars, stream, tl, ns, nh, marked, handing, crewUp, lease, nextRecv,
                   lent, enabled, guard, fk, wgVars, sockVars, fate, tkey, arrived, rebinds,
                   stops, abandons, stolen, forgotten>>

(***************************************************************************)
(* pipe_rx_forget, end_stream, stop_reading, abandon, crew_stop.           *)
(***************************************************************************)

Fg ==
    /\ lpc = "fg"
    /\ IF stream # "none" /\ lease = fk
       THEN esD' = FALSE /\ lpc' = "es" /\ stack' = <<[pc |-> "fg2", d |-> esD]>> \o stack
       ELSE Goto("fg2")
    /\ UNCHANGED <<entryVars, ringVars, thrVars, stream, tl, ns, nh, marked, handing, crewUp,
                   lease, nextRecv, lent, enabled, guard, fk, wgVars, sockVars, envVars>>

\* WireGuard wipes the keypair once forget returns.
Fg2 ==
    /\ lpc = "fg2"
    /\ wgLive' = wgLive \ {fk}
    /\ forgotten' = forgotten \cup {fk}
    /\ Return
    /\ UNCHANGED <<entryVars, ringVars, thrVars, stream, tl, ns, nh, marked, handing, crewUp,
                   lease, nextRecv, lent, enabled, guard, fk, wgCur, peerKey, sockVars, fate,
                   tkey, arrived, rebinds, stops, abandons, stolen, err>>

Es ==
    /\ lpc = "es"
    /\ IF stream = "reading" THEN Call("sr", "es2") ELSE Goto("es2")
    /\ UNCHANGED <<entryVars, ringVars, thrVars, stream, tl, ns, nh, marked, handing, crewUp,
                   lease, nextRecv, lent, enabled, guard, fk, wgVars, sockVars, envVars>>

Es2 ==
    /\ lpc = "es2"
    /\ IF stream = "none" \/ handing
       THEN Return /\ UNCHANGED <<guard, handing, err>>
       ELSE /\ err' = Chk("end" \notin guard, "pipe_enter aborts: a stream end inside one")
            /\ guard' = guard \cup {"end"} /\ handing' = TRUE /\ Goto("es3")
    /\ UNCHANGED <<entryVars, ringVars, thrVars, stream, tl, ns, nh, marked, crewUp, lease,
                   nextRecv, lent, enabled, fk, wgVars, sockVars, fate, tkey, arrived, rebinds,
                   stops, abandons, stolen, forgotten>>

\* The hand-over loop in end_stream: hand the rest over, seeing or abandoning.
Es3 ==
    /\ lpc = "es3"
    /\ \/ /\ HandedAll \* finish, then pipe_leave
          /\ err' = Chk(~(crewUp /\ pc[R] \in {"read", "poll"}),
                        "the loop closes the reader's duplicate while it reads")
          /\ fdOpen' = IF crewUp THEN FALSE ELSE fdOpen
          /\ ringKey' = 0 /\ lease' = 0 /\ nextRecv' = 0 /\ stream' = "none"
          /\ handing' = FALSE /\ guard' = guard \ {"end"}
          /\ Return
          /\ UNCHANGED <<entryVars, ringRecv, go, stopRead, quit, seed, intr, notified, readyEv,
                         evOpen, fdGen, tl, ns, nh, marked, fate, wgLive, wgCur, forgotten>>
       \/ /\ ~HandedAll /\ ns > 0
          /\ HandOverVals(esD)
          \* a callback may wipe the keypair: pipe_rx_forget sees handing and returns
          /\ \E wipe \in BOOLEAN :
                /\ wipe => (esD /\ lease \in wgLive)
                /\ wgLive' = IF wipe THEN wgLive \ {lease} ELSE wgLive
                /\ forgotten' = IF wipe THEN forgotten \cup {lease} ELSE forgotten
          /\ UNCHANGED <<ready, opened, elast, epk, eok, busy, ringRecv, ringKey, go, quit, seed,
                         notified, readyEv, evOpen, fdOpen, fdGen, marked, lpc, stack, esD,
                         stream, lease, handing, guard>>
       \/ /\ ~HandedAll /\ ns = 0 /\ See
          /\ UNCHANGED <<space, ready, etr, elast, epk, eok, busy, ringVars, tl, nh, fate,
                         wgLive, wgCur, nextRecv, lpc, stack, esD, stream, lease, handing,
                         guard, forgotten>>
       \/ /\ ~HandedAll /\ ns = 0 /\ crewUp \* see(PIPE_GROUP_MS) times out
          /\ Call("ab", "es3")
          /\ UNCHANGED <<entryVars, ringVars, tl, ns, nh, marked, fate, wgLive, wgCur,
                         nextRecv, stream, lease, handing, guard, forgotten, err>>
    /\ UNCHANGED <<thrVars, crewUp, lent, enabled, fk, peerKey, sockVars, tkey, arrived,
                   rebinds, stops, abandons, stolen>>

\* stop_reading: request_end, then wait for the marker or a full ring.
Sr ==
    /\ lpc = "sr"
    /\ stopRead' = TRUE /\ intr' = TRUE
    /\ err' = Chk(evOpen, "the loop signals a closed interrupt eventfd")
    /\ Goto("sr2")
    /\ UNCHANGED <<entryVars, ringRecv, ringKey, go, quit, seed, notified, readyEv, evOpen,
                   fdOpen, fdGen, thrVars, stream, tl, ns, nh, marked, handing, crewUp, lease,
                   nextRecv, lent, enabled, guard, fk, wgVars, sockVars, fate, tkey, arrived,
                   rebinds, stops, abandons, stolen, forgotten>>

Sr2 ==
    /\ lpc = "sr2"
    /\ \/ /\ marked \/ ns = Depth \* the reader has left the socket: give it back
          /\ lent' = FALSE /\ stream' = "ending" /\ Return
          /\ UNCHANGED <<opened, ns, marked, err>>
       \/ /\ ~marked /\ ns < Depth /\ See /\ Goto("sr2")
          /\ UNCHANGED <<lent, stream>>
       \/ /\ ~marked /\ ns < Depth \* see(PIPE_GROUP_MS) times out: abandon
          /\ lpc' = "ab" /\ UNCHANGED <<stack, esD>> \* abandon returns for stop_reading
          /\ UNCHANGED <<opened, ns, marked, lent, stream, err>>
    /\ UNCHANGED <<space, ready, etr, elast, epk, eok, busy, ringVars, thrVars, tl, nh,
                   handing, crewUp, lease, nextRecv, enabled, guard, fk, wgVars, sockVars, fate,
                   tkey, arrived, rebinds, stops, abandons, stolen, forgotten>>

\* abandon: wipe the ring's key, stop the crew, end the stream at seen.
Ab ==
    /\ lpc = "ab"
    /\ ringKey' = 0 /\ abandons' = abandons + 1
    /\ Call("cs", "ab2")
    /\ UNCHANGED <<entryVars, ringRecv, go, stopRead, quit, seed, intr, notified, readyEv,
                   evOpen, fdOpen, fdGen, thrVars, stream, tl, ns, nh, marked, handing, crewUp,
                   lease, nextRecv, lent, enabled, guard, fk, wgVars, sockVars, fate, tkey,
                   arrived, rebinds, stops, stolen, forgotten, err>>

Ab2 ==
    /\ lpc = "ab2"
    /\ lent' = FALSE /\ stream' = "ending"
    /\ Return
    /\ UNCHANGED <<entryVars, ringVars, thrVars, tl, ns, nh, marked, handing, crewUp, lease,
                   nextRecv, enabled, guard, fk, wgVars, sockVars, envVars>>

\* crew_stop: tell every thread to quit and ring every bell, then join.
\* Trains the reader read past seen are never handed over, and neither is a
\* seed train the reader has not yet taken.
Cs ==
    /\ lpc = "cs"
    /\ IF ~crewUp
       THEN Return /\ UNCHANGED <<space, ready, quit, stopRead, intr, go, fate, err>>
       ELSE /\ quit' = TRUE /\ stopRead' = TRUE /\ intr' = TRUE /\ go' = 1
            /\ space' = [e \in Ent |-> 1] /\ ready' = [e \in Ent |-> 1]
            /\ fate' = [t \in T |-> IF \/ \E i \in ns..(nh - 1) : etr[E(i)] = t
                                       \/ seed /\ etr[HeadE] = t
                                    THEN "dropped" ELSE fate[t]]
            /\ err' = Chk(evOpen, "the loop signals a closed interrupt eventfd")
            /\ Goto("cs_j")
    /\ UNCHANGED <<opened, etr, elast, epk, eok, busy, ringRecv, ringKey, seed, notified,
                   readyEv, evOpen, fdOpen, fdGen, thrVars, stream, tl, ns, nh, marked, handing,
                   crewUp, lease, nextRecv, lent, enabled, guard, fk, wgVars, sockVars, tkey,
                   arrived, rebinds, stops, abandons, stolen, forgotten>>

CsJoin ==
    /\ lpc = "cs_j"
    /\ \E t \in Threads :
         /\ tst[t] = "live"
         /\ tst' = [tst EXCEPT ![t] = IF pc[t] = "gone" THEN "none" ELSE "stranded"]
    /\ UNCHANGED <<entryVars, ringVars, pc, idx, lkey, rtrain, loopVars, wgVars, sockVars,
                   envVars>>

\* end_events: close the eventfds, or park them while a stranded thread may use them.
Cs3 ==
    /\ lpc = "cs_j" /\ \A t \in Threads : tst[t] # "live"
    /\ evOpen' = (evOpen /\ ~Settled)
    /\ readyEv' = FALSE
    /\ crewUp' = FALSE
    /\ Return
    /\ UNCHANGED <<entryVars, ringRecv, ringKey, go, stopRead, quit, seed, intr, notified,
                   fdOpen, fdGen, thrVars, stream, tl, ns, nh, marked, handing, lease, nextRecv,
                   lent, enabled, guard, fk, wgVars, sockVars, envVars>>

\* pipe_drain's receive half: pipe_rx_close is end_stream(1).
Pd ==
    /\ lpc = "pd"
    /\ err' = Chk(guard = {}, "pipe_enter aborts: a drain inside pipeline work")
    /\ guard' = guard \cup {"drain"}
    /\ esD' = TRUE /\ lpc' = "es" /\ stack' = <<[pc |-> "pd2", d |-> esD]>> \o stack
    /\ UNCHANGED <<entryVars, ringVars, thrVars, stream, tl, ns, nh, marked, handing, crewUp,
                   lease, nextRecv, lent, enabled, fk, wgVars, sockVars, fate, tkey, arrived,
                   rebinds, stops, abandons, stolen, forgotten>>

Pd2 ==
    /\ lpc = "pd2"
    /\ guard' = guard \ {"drain"}
    /\ Return
    /\ UNCHANGED <<entryVars, ringVars, thrVars, stream, tl, ns, nh, marked, handing, crewUp,
                   lease, nextRecv, lent, enabled, fk, wgVars, sockVars, envVars>>

\* magic_assert_idle aborts if the reader still holds the socket; then the
\* socket closes with whatever is queued on it, and a new one opens.
Rb2 ==
    /\ lpc = "rb2"
    /\ err' = Chk(stream # "reading" /\ ~lent, "magic_assert_idle aborts: the reader holds the socket")
    /\ fate' = [t \in T |-> IF \E i \in 1..Len(queue) : queue[i] = t THEN "closed" ELSE fate[t]]
    /\ queue' = <<>> /\ sockGen' = sockGen + 1 /\ rebinds' = rebinds - 1
    /\ Return
    /\ UNCHANGED <<entryVars, ringVars, thrVars, stream, tl, ns, nh, marked, handing, crewUp,
                   lease, nextRecv, lent, enabled, guard, fk, wgVars, tkey, arrived, stops,
                   abandons, stolen, forgotten>>

\* pipe_stop: drain, then pipe_rx_configure(0): end_stream and crew_stop.
Sp2 ==
    /\ lpc = "sp2"
    /\ enabled' = FALSE /\ stops' = stops - 1
    /\ Goto("cs")
    /\ UNCHANGED <<entryVars, ringVars, thrVars, stream, tl, ns, nh, marked, handing, crewUp,
                   lease, nextRecv, lent, guard, fk, wgVars, sockVars, fate, tkey, arrived,
                   rebinds, abandons, stolen, forgotten, err>>

LoopInternal ==
    \/ D1 \/ D2 \/ D3 \/ Fg \/ Fg2 \/ Es \/ Es2 \/ Es3 \/ Sr \/ Sr2 \/ Ab \/ Ab2
    \/ Cs \/ CsJoin \/ Cs3 \/ Pd \/ Pd2 \/ Rb2 \/ Sp2

(***************************************************************************)
(* The reader: pipe_rx_read.                                               *)
(***************************************************************************)

RGo ==
    /\ pc[R] = "wait" /\ go = 1
    /\ go' = 0
    /\ pc' = [pc EXCEPT ![R] = IF quit THEN "exit" ELSE "space"]
    /\ UNCHANGED <<entryVars, ringRecv, ringKey, stopRead, quit, seed, intr, notified, readyEv,
                   evOpen, fdOpen, fdGen, idx, lkey, tst, rtrain, loopVars, wgVars, sockVars,
                   envVars>>

RSpace ==
    /\ pc[R] = "space" /\ space[HeadE] = 1
    /\ space' = [space EXCEPT ![HeadE] = 0]
    /\ pc' = [pc EXCEPT ![R] = "fill"]
    /\ UNCHANGED <<ready, opened, etr, elast, epk, eok, busy, ringVars, idx, lkey, tst, rtrain,
                   loopVars, wgVars, sockVars, envVars>>

\* After space: quit, the seed train, or read.
RFill ==
    /\ pc[R] = "fill"
    /\ IF quit
       THEN pc' = [pc EXCEPT ![R] = "exit"] /\ UNCHANGED <<busy, seed, rtrain, err>>
       ELSE /\ err' = Chk(busy[HeadE] = {}, "the reader fills an entry someone else holds")
            /\ busy' = [busy EXCEPT ![HeadE] = {R}]
            /\ IF seed
               THEN seed' = FALSE /\ rtrain' = etr[HeadE] /\ pc' = [pc EXCEPT ![R] = "post"]
               ELSE pc' = [pc EXCEPT ![R] = "recv"] /\ UNCHANGED <<seed, rtrain>>
    /\ UNCHANGED <<space, ready, opened, etr, elast, epk, eok, ringRecv, ringKey, go, stopRead,
                   quit, intr, notified, readyEv, evOpen, fdOpen, fdGen, idx, lkey, tst,
                   loopVars, wgVars, sockVars, fate, tkey, arrived, rebinds, stops, abandons,
                   stolen, forgotten>>

\* receive: the stop check ...
RCheck ==
    /\ pc[R] = "recv"
    /\ pc' = [pc EXCEPT ![R] = IF stopRead THEN "post" ELSE "read"]
    /\ UNCHANGED <<entryVars, ringVars, idx, lkey, tst, rtrain, loopVars, wgVars, sockVars,
                   envVars>>

\* ... then recvmmsg on the duplicate, or poll on EAGAIN. A reader past its
\* stop check when the loop abandons it can take one train the loop owns.
RRead ==
    /\ pc[R] = "read"
    /\ \/ /\ fdGen = sockGen /\ queue # <<>>
          /\ err' = Chk(/\ fdOpen
                        /\ (lent \/ quit) \* a live reader reads only a lent socket
                        /\ (lent \/ stolen < abandons),
                        "the reader reads a socket it does not hold")
          /\ stolen' = IF lent THEN stolen ELSE stolen + 1
          /\ rtrain' = Head(queue) /\ queue' = Tail(queue)
          /\ fate' = [fate EXCEPT ![Head(queue)] = "ring"]
          /\ pc' = [pc EXCEPT ![R] = "post"]
       \/ /\ ~(fdGen = sockGen /\ queue # <<>>)
          /\ err' = Chk(fdOpen /\ evOpen, "the reader polls a closed descriptor")
          /\ pc' = [pc EXCEPT ![R] = "poll"]
          /\ UNCHANGED <<queue, rtrain, fate, stolen>>
    /\ UNCHANGED <<entryVars, ringVars, idx, lkey, tst, loopVars, wgVars, sockGen, tkey,
                   arrived, rebinds, stops, abandons, forgotten>>

RPoll ==
    /\ pc[R] = "poll"
    /\ (fdGen = sockGen /\ queue # <<>>) \/ intr
    /\ err' = Chk(fdOpen /\ evOpen, "the reader polls a closed descriptor")
    /\ intr' = FALSE \* reads the interrupt, stale or not
    /\ pc' = [pc EXCEPT ![R] = "recv"]
    /\ UNCHANGED <<entryVars, ringRecv, ringKey, go, stopRead, quit, seed, notified, readyEv,
                   evOpen, fdOpen, fdGen, idx, lkey, tst, rtrain, loopVars, wgVars, sockVars,
                   fate, tkey, arrived, rebinds, stops, abandons, stolen, forgotten>>

\* Back in read_stream: quit drops what was read; else classify, ring ready.
RPost ==
    LET e == HeadE
        last == rtrain = 0
    IN
    /\ pc[R] = "post"
    /\ IF quit
       THEN /\ fate' = IF rtrain = 0 THEN fate
                       ELSE [fate EXCEPT ![rtrain] = IF lent THEN "dropped" ELSE "stolen"]
            /\ busy' = [busy EXCEPT ![e] = {}]
            /\ pc' = [pc EXCEPT ![R] = "exit"]
            /\ UNCHANGED <<ready, etr, elast, epk, nh>>
       ELSE /\ etr' = [etr EXCEPT ![e] = rtrain]
            /\ elast' = [elast EXCEPT ![e] = last]
            /\ epk' = [epk EXCEPT ![e] = ~last /\ tkey[rtrain] = ringRecv]
            /\ busy' = [busy EXCEPT ![e] = {}]
            /\ nh' = nh + 1
            /\ ready' = [ready EXCEPT ![e] = 1]
            /\ pc' = [pc EXCEPT ![R] = IF last THEN "wait" ELSE "space"]
            /\ UNCHANGED fate
    /\ rtrain' = 0
    /\ UNCHANGED <<space, opened, eok, ringVars, idx, lkey, tst, lpc, stack, stream, tl, ns,
                   marked, handing, crewUp, lease, nextRecv, lent, enabled, guard, esD, fk,
                   wgVars, sockVars, tkey, arrived, rebinds, stops, abandons, stolen, forgotten,
                   err>>

\* On exit the reader closes ring.fd itself.
RExit ==
    /\ pc[R] = "exit"
    /\ fdOpen' = FALSE
    /\ pc' = [pc EXCEPT ![R] = "gone"]
    /\ UNCHANGED <<entryVars, ringRecv, ringKey, go, stopRead, quit, seed, intr, notified,
                   readyEv, evOpen, fdGen, idx, lkey, tst, rtrain, loopVars, wgVars, sockVars,
                   envVars>>

ReaderStep == RGo \/ RSpace \/ RFill \/ RCheck \/ RRead \/ RPoll \/ RPost \/ RExit

(***************************************************************************)
(* Lanes: pipe_rx_open.                                                    *)
(***************************************************************************)

LWait(l) ==
    /\ pc[l] = "wait" /\ ready[idx[l]] = 1
    /\ ready' = [ready EXCEPT ![idx[l]] = 0]
    /\ pc' = [pc EXCEPT ![l] = "chk"]
    /\ UNCHANGED <<space, opened, etr, elast, epk, eok, busy, ringVars, idx, lkey, tst, rtrain,
                   loopVars, wgVars, sockVars, envVars>>

\* Quit, or copy the ring's key (wiped to 0 after an abandon) and open. Only a
\* stranded lane may still open with the key of a keypair WireGuard wiped.
LOpen(l) ==
    LET e == idx[l] IN
    /\ pc[l] = "chk"
    /\ IF quit
       THEN pc' = [pc EXCEPT ![l] = "exit"] /\ UNCHANGED <<busy, lkey, err>>
       ELSE /\ err' = Chk(/\ busy[e] = {}
                          /\ (tst[l] = "live" /\ epk[e] => ringKey \notin forgotten),
                          "a lane opens an entry someone holds, or a live lane a wiped key")
            /\ busy' = [busy EXCEPT ![e] = {l}]
            /\ lkey' = [lkey EXCEPT ![l] = IF epk[e] THEN ringKey ELSE 0]
            /\ pc' = [pc EXCEPT ![l] = "open"]
    /\ UNCHANGED <<space, ready, opened, etr, elast, epk, eok, ringVars, idx, tst, rtrain,
                   loopVars, wgVars, sockVars, fate, tkey, arrived, rebinds, stops, abandons,
                   stolen, forgotten>>

\* Record the result, wipe the copy, ring opened, notify the loop.
LDone(l) ==
    LET e == idx[l] IN
    /\ pc[l] = "open"
    /\ eok' = [eok EXCEPT ![e] = epk[e] /\ lkey[l] # 0 /\ lkey[l] = tkey[etr[e]]]
    /\ lkey' = [lkey EXCEPT ![l] = 0]
    /\ busy' = [busy EXCEPT ![e] = {}]
    /\ opened' = [opened EXCEPT ![e] = 1]
    /\ notified' = TRUE
    /\ readyEv' = (readyEv \/ ~notified)
    /\ err' = Chk(notified \/ evOpen, "a lane signals a closed eventfd")
    /\ idx' = [idx EXCEPT ![l] = (e + Lanes) % Depth]
    /\ pc' = [pc EXCEPT ![l] = "wait"]
    /\ UNCHANGED <<space, ready, etr, elast, epk, ringRecv, ringKey, go, stopRead, quit, seed,
                   intr, evOpen, fdOpen, fdGen, tst, rtrain, loopVars, wgVars, sockVars, fate,
                   tkey, arrived, rebinds, stops, abandons, stolen, forgotten>>

LExit(l) ==
    /\ pc[l] = "exit"
    /\ pc' = [pc EXCEPT ![l] = "gone"]
    /\ UNCHANGED <<entryVars, ringVars, idx, lkey, tst, rtrain, loopVars, wgVars, sockVars,
                   envVars>>

LaneStep(l) == LWait(l) \/ LOpen(l) \/ LDone(l) \/ LExit(l)

Next ==
    \/ Arrive \/ PeerRekey
    \/ LoopRead \/ DispatchOp \/ IdleOp \/ ForgetOp \/ RebindOp \/ StopOp \/ ConfigureOp
    \/ LoopInternal
    \/ ReaderStep
    \/ \E l \in LaneIds : LaneStep(l)

\* The loop runs its own steps, reads its socket and serves its eventfd and
\* timers; threads that can step do.
Fairness ==
    /\ WF_vars(LoopInternal)
    /\ WF_vars(LoopRead \/ DispatchOp)
    /\ WF_vars(IdleOp)
    /\ WF_vars(ReaderStep)
    /\ \A l \in LaneIds : WF_vars(LaneStep(l))

Spec == Init /\ [][Next]_vars /\ Fairness

(***************************************************************************)
(* Properties                                                              *)
(***************************************************************************)

TypeOK ==
    /\ stream \in {"none", "reading", "ending"}
    /\ tl \in Ent /\ ns \in 0..Depth /\ nh \in 0..Depth /\ ns <= nh
    /\ ringKey \in 0..Keys /\ lease \in 0..Keys
    /\ \A t \in T : fate[t] \in {"new", "queued", "ring"} \cup Terminal

\* Entry exclusivity, live descriptors, only a lent socket is read (apart from
\* the documented train), forgotten keys, the re-entry guard, magic_assert_idle.
NoError == err = None

\* No stream: no key copy and no duplicate the loop still owns.
IdleClean ==
    stream = "none" =>
        /\ ringKey = 0 /\ lease = 0 /\ ~lent
        /\ (crewUp /\ pc[R] # "gone" /\ tst[R] = "live") => ~fdOpen

\* The documented exception: after each abandonment the stranded reader may
\* take at most one train from the loop's socket, and drops it.
OneTrainPerAbandon == stolen <= abandons

\* A train that reaches the socket is delivered, dropped on a counted path
\* (abandon, forget, the one stolen train), rejected by WireGuard for a key it
\* wiped, or closed with its socket.
TrainsSettle == \A t \in T : fate[t] \in {"queued", "ring"} ~> fate[t] \in Terminal

\* A forgotten key leaves the ring and the lease.
KeysLeave == \A k \in K : (k \in forgotten) ~> (ringKey # k /\ lease # k)
=============================================================================
