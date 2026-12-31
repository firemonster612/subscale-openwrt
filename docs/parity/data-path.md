# Data path stage 2a: UDP batching

The kernel-TUN data path sends and receives WireGuard over UDP in batches, as the
reference's magicsock does through `net/batching` (`sendUDPBatch`, `coalesceMessages`,
`WriteBatchTo`, `ReadBatch`, `tryEnableUDPOffload`). When TUN is readable the engine reads
batches of up to 48 packets, each encrypted in place in a 1312-byte transmit slot; WireGuard counters,
staging and timers see every packet in order as before. magicsock picks each packet's path
as before and queues the UDP copy; a DERP copy first flushes the UDP queue, so it cannot
overtake older packets. At the end of the pass it sends
the queue per address in order of first appearance: runs of equal-size datagrams (the last
may be shorter) share one message with `UDP_SEGMENT`, at most 64 segments and 65507
(IPv4) or 65527 (IPv6) bytes, and all of a family's messages go in one `sendmmsg` system
call. musl's 64-bit `sendmmsg` loops over `sendmsg`, so `src/base/udp_batch.c` makes the
system call itself. An immediate UDP send (disco, STUN, handshakes, keepalives, WireGuard-only
peers), a queued peer's path change, a full queue and every receive flush the queue first, so
the peer's replay window sees our order. Peer relay paths batch too, with the Geneve header
as its own iovec; WireGuard-only peers, disco and STUN stay single. DERP is unchanged.

Receives turn `UDP_GRO` on and read into the same 64 KiB buffer, then split each train at
the segment size from its control message before the unchanged STUN, disco, Geneve and
WireGuard classification. WireGuard decrypts each datagram in place there; only DERP
packets are still copied. [Stage 2b](#data-path-stage-2b-tun-offload) coalesces the TUN writes.

Offloads are detected per socket at bind time, IPv4 and IPv6 independently:
`getsockopt(UDP_SEGMENT)` and `setsockopt(UDP_GRO)`. `TS_DEBUG_DISABLE_UDP_GSO` and
`TS_DEBUG_DISABLE_UDP_GRO` (ParseBool's true spellings) and the `disable-udp-gso` and
`disable-udp-gro` node attributes turn them off; `never-gso-equal-tail` adds the reference's
1-byte sentinel datagram to all-equal runs and segments only addresses with 8 or more
datagrams in the batch. As in the reference, `EIO` from a segmented send turns segmentation
off for that socket, logs `magicsock: disabled UDP GSO on <laddr>, NIC(s) may not support
checksum offload` and resends what was not sent, singly; a rebind probes again. Where the
reference rebinds the sockets when a node attribute changes, we set the options on the
bound sockets, log the reference's line, clear every peer's preferred path as its rebind
does, and re-STUN. When the socket's send buffer is full (`EAGAIN`), the reference blocks the
sending goroutine until it is writable; one thread cannot, so a flush waits up to 10 ms in
total and then drops what is left. After any other send error the rest of that destination's
packets in the flush are dropped, as in the reference. The reference also counts receive
queue overflows (`SO_RXQ_OVFL`) in a client metric; we do not.

The `gro` feature tag does not cover this: `ts_omit_gro` removes netstack's GRO, the TUN
device's GRO settings and `set-udp-gro-forwarding`, and the reference builds `net/batching`
whatever the tags.

Memory and size: the batch buffer is 65536 bytes of `.bss`, page-aligned (48 slots x 1312 =
62976 fit in it). Ten seconds after its last use, with nothing queued in it, the daemon returns
its pages and the TUN buffer's to Linux (`MADV_DONTNEED`). `struct udp_batch` 8024, the transmit queue 48 x 56 = 2688 (`struct tx_entry`),
`struct udp_batch_rx` 128 on the stack; magic.bss 959344 -> 1035607. Peak RssAnon over 48
`tun-bulk` daemons: 1256 -> 1356 kB median (1300 -> 1364 kB max); VmHWM 5660 -> 6112 kB
median, the extra being file-backed binary pages. Nothing is touched before traffic
except the first page of the buffer for the first received datagram. Stripped sos-aarch64:
router +3096, full +3056. The maintainers raised the router ceiling for this throughput work, and
again on 2026-11-19, after ten bug reviews of the router profile's modules led to 99 fixes
and a measurement pass found only 2464 bytes that could be taken back without changing
behaviour. `ROUTER_CEILING` in `tools/checks/budget.py` holds the current ceiling.

Proof: `unit_udp_batch` covers coalescing without sockets (equal runs, a short tail, a size
change mid-run, the payload and segment caps for IPv4 and IPv6, two addresses, Geneve
headers, the sentinel rules) and trains over loopback (a short last datagram, a train of
one, GRO off). `unit_magic_udp` sends through magicsock over loopback: two peers
interleaved arrive in order from one `sendmmsg`, an injected `EIO` falls back and stays
off, an immediate send follows the queue, a path change flushes, a GRO train reaches
WireGuard one datagram at a time, and `TS_DEBUG_DISABLE_UDP_GSO` keeps a rebound socket
unsegmented. Opt-in scenarios: `tun-bulk` (below), `tun-udp` (100000 sequence-numbered
datagrams per direction at 25000/s, fixed 1200-byte and mixed sizes, counting loss,
reordering and duplicates) and `tun-soak` (64 MiB transfers back to back for ten one-minute
cycles, node1's daemon restarted after each, the middle cycle forced onto DERP by blackhole
routes; a transfer over 30 s fails).

`tun-bulk`, 12 interleaved trials per binary and pairing on the x86_64 dev host (load
average 17-39), parent 7509b38 against this change; CPU seconds per GiB of our daemon,
median [range], user + system:

| Pairing, direction | MB/s before | MB/s after | Sender before | Sender after | Receiver before | Receiver after |
|---|---:|---:|---:|---:|---:|---:|
| ours -> ours (n=48) | 139 [100, 149] | 229 [148, 258] | 7.62 [7.12, 10.16] | 4.08 [3.80, 5.16] | 7.12 [6.44, 9.12] | 4.56 [4.12, 5.88] |
| ours -> ref (n=48) | 140 [74, 153] | 375 [248, 415] | 7.60 [7.00, 10.12] | 2.80 [2.56, 3.80] | ref | ref |
| ref -> ours (n=48) | 150 [90, 167] | 216 [127, 246] | ref | ref | 7.12 [6.40, 8.80] | 4.92 [4.28, 6.32] |

The reference receiving from us falls from 11.92 to 2.80 CPU s/GiB, and sending to us from
5.84 to 3.64: our segmented data and ACKs reach it as GRO trains. System calls per TUN packet (per-task tracepoint
counts over a whole ours/ours run): 2.04 -> 1.04, of which UDP 1.0 -> 0.03, 32.4
packets per UDP system call; TUN reads and writes stay one per packet. With
`TS_DEBUG_DISABLE_UDP_GSO=true TS_DEBUG_DISABLE_UDP_GRO=true`, 4 trials against the parent
interleaved: sender 7.70 vs 8.50, receiver 7.12 vs 7.54 CPU s/GiB, so the fallback is not
slower. `tun-udp`, 3 runs per binary and pairing: no reordering or duplicates either way; ours
-> ref fixed-size loses 17 of 100000 in every run with both binaries, and nothing else is
lost. `tun-soak` with our daemons passes for both binaries: 1399 transfers after, 886 before,
none stalled; after a restart the first transfer waits up to 16.7 s (both binaries) for the
peer's stale session to time out. DERP-only throughput in three short soaks: 61-65 MB/s
before and after.

# Data path stage 2b: TUN offload

The TUN opens as wireguard-go's `tun_linux.go` opens it: `IFF_VNET_HDR`, then
`TUNSETOFFLOAD` with checksum and TCP segmentation offload (`TUN_F_CSUM | TUN_F_TSO4 |
TUN_F_TSO6`), which must succeed once the kernel grants the header, then the same plus UDP
segmentation (`TUN_F_USO4 | TUN_F_USO6`, Linux 6.2), whose failure only turns UDP
coalescing off. A kernel that does not grant the header gets one packet per read and write,
as before. Every frame then starts with a 10-byte virtio-net header.

Reads. One `read` takes a whole frame into a 64 KiB buffer. `src/proto/gso.c` decodes the
header as `handleVirtioRead` does (the transport header length comes from the packet, not
the kernel's `hdr_len`) and cuts it as `GSOSplit` does: each segment gets the headers, its
share of the payload, an IPv4 ID of first + i and fresh IPv4 header checksum, or an IPv6
payload length, a TCP sequence number with FIN and PSH only on the last segment, or a UDP
length, and a full transport checksum. A frame that is not cut but carries
`NEEDS_CSUM` gets its partial checksum completed. So the packet filter, Quad100 DNS (which
checks UDP checksums), netstack, ICMP handling, masquerading and SSH rewriting all see
whole packets with complete checksums, as the reference's tstun does. The engine reads a
frame to its end, sending a UDP batch each time the 48 transmit slots fill, and stops a pass
once it has read 48 packets and finished the current frame. Deliberate differences: a frame
the reference rejects (the device would be closed there, `Failed to read packet from TUN
device`) is dropped; a frame whose packets would exceed the TUN MTU is dropped, as an
oversized packet was before; the reference drops segments past its slab
(`ErrTooManySegments`), which we never need to.

Writes. Decrypted packets that pass the filter are copied into the same 64 KiB buffer (the
read side never holds a frame while packets wait: `tun_read` writes them out first, and
`tun_queue` writes alone while a frame is pending) and given to `src/proto/gro.c`, a port of
`handleGRO`, `tcpGRO` and `udpGRO` with the reference's conditions: same flow (addresses,
ports, and for TCP the acknowledgment number), equal ToS/DF/TTL or traffic class/hop limit,
no IPv4 options or fragments, TCP flags ACK or ACK|PSH with equal options, sequence
continuity in either direction, no segment after a short one or a PSH, at most 65535 bytes,
and valid checksums on both packets before they merge; UDP only joins a flow's last item, so
datagrams keep their order. Flows are found by scanning the batch instead of maps. At the
end of the event-loop pass (a zero-delay timer, so UDP and DERP receives both reach it) each
item goes out as one `writev`: a coalesced one with a virtio-net header (`NEEDS_CSUM`,
`GSO_TCPV4/TCPV6` or `GSO_UDP_L4`), fixed lengths, the IPv4 header checksum and the
pseudo-header sum in the transport checksum; anything else alone with a zero header, in the
order its first packet arrived. A batch holds 64 packets or the buffer's 65546 bytes; a full
batch is written early. As in the reference, a failed write counts every packet of its batch
in the inbound error drop metric. Packets from netstack and Quad100 are written at once.

Knobs, which `ts_omit_gro` removes in the reference and `OMIT=gro` removes here
(`src/os/tun_gro.c`): `TS_TUN_DISABLE_UDP_GRO` and `TS_TUN_DISABLE_TCP_GRO` (ParseBool
true), the `disable-tun-udp-gro` and `disable-tun-tcp-gro` node attributes (only a change
toward disabled acts, with the reference's `wgengine: TUN GRO knobs changed (...); applying`
line; disabling lasts until restart), and the probe after the link comes up: two TCP
segments from and to 100.100.100.100 with TTL 0, coalesced and written; `EINVAL` turns both
TCP and UDP coalescing off and logs `tstun: disabled TUN TCP & UDP GRO due to GRO probe
error: invalid argument`. They switch coalescing only; reads stay offloaded, as in the
reference. Under `ts_omit_gro` the reference keeps the virtio-net header, segmentation and
coalescing, so the router profile (which omits `gro` with `netstack`) keeps them too.

Memory and size: the frame/queue buffer is 65546 bytes of `.bss` in `src/os/tun.c`, the
coalescing batch (`struct gro`, 64 items of 32 bytes and 64 fragments of 16) 3080, the
read/queue state about 64, and `tun_flush` puts 65 iovecs (1040 bytes) on the stack;
os.bss 400908 -> 469598. Pages are touched only by traffic. Peak RssAnon of our daemons
over the `tun-bulk` trials 1356 -> 1444 kB, VmHWM 6048 -> 6044 kB. Stripped sos-aarch64:
router +4560, full +5552.

Proof: oracle ops `tun_gso_split` (kernel-shaped TSO/USO frames for IPv4 and IPv6 with
options, NEEDS_CSUM, odd segment sizes and bent headers, through `handleVirtioRead`) and
`tun_gro` (trains of up to four flows with reordering, PSH, FIN/SYN, size changes, unequal
IP fields, acknowledgments or options, bad checksums, fragments and junk, through
`handleGRO`), and `unit_tun_offload` with every case of wireguard-go's
`offload_linux_test.go`; `check-omit-gro` compares `OMIT=gro` with the reference built with
`ts_omit_gro`.

`tun-bulk` and `tun-bulk-subnet` on the x86_64 dev host, three interleaved rounds per
binary and pairing (bbea2e3 against this change), CPU seconds per GiB of our daemon, user +
system, median; MB/s median [range]:

| Scenario, direction | MB/s before | MB/s after | Sender before | after | Receiver before | after |
|---|---:|---:|---:|---:|---:|---:|
| tun-bulk ours -> ours (n=12) | 274 [216, 298] | 625 [387, 674] | 3.52 | 1.66 | 3.80 | 1.72 |
| tun-bulk ours -> ref | 457 [428, 485] | 674 [636, 717] | 2.30 | 1.56 | ref | ref |
| tun-bulk ref -> ours | 262 [238, 281] | 609 [556, 634] | ref | ref | 4.06 | 1.74 |
| tun-bulk-subnet ours -> ours (n=6) | 272 [250, 305] | 619 [543, 637] | 3.40 | 1.60 | 3.76 | 1.68 |
| tun-bulk-subnet ours -> ref | 466 [447, 482] | 664 [653, 691] | 2.30 | 1.56 | ref | ref |
| tun-bulk-subnet ref -> ours | 260 [241, 277] | 589 [486, 629] | ref | ref | 4.08 | 1.76 |

The reference to itself measured 1129 MB/s at 1.56 / 1.60 s/GiB. System calls per 1228-byte
data segment (per-task tracepoint counts): ours -> ours sender 1.59 -> 0.14, receiver
1.56 -> 0.16; sending to the reference 1.15 -> 0.17, receiving from it 1.58 -> 0.16. With
the knobs, ours -> ours: `TS_TUN_DISABLE_UDP_GRO` 677 MB/s, 1.50 / 1.56 s/GiB;
`TS_TUN_DISABLE_TCP_GRO` 325 MB/s, 2.50 / 3.22; both 323 MB/s, 2.46 / 3.18 and
0.59 / 1.55 system calls per segment, still below the old build.

## WireGuard crypto helpers

An idle daemon is one thread. Under bulk traffic on a direct UDP path, helper threads share
the cipher work and one of them may issue the UDP batch send. Both profiles build up to
three (`make CRYPTO_WORKERS=n` sets the build limit; 0 compiles the helpers out, and every
level then behaves as `eco`). `UTS_LEVEL` picks the policy at run time:

| `UTS_LEVEL` | Helpers | Started |
| --- | --- | --- |
| `eco` | none | never |
| `balanced` (unset or unknown) | up to 2 | one when the loop saturates, the second on a later saturated window |
| `max` | the usable CPUs minus one, up to 2 on x86-64 | all at the first bulk group |

The build limit and the usable CPUs minus one cap every level. `UTS_CRYPTO_WORKERS=n`, when
set, replaces the level's count with n (0 turns the helpers off) and starts them at the first
bulk group. On x86-64, `max` parks an idle helper after 128 polls. Other builds and levels
use 2,048 polls.

Both tiers that build the pipeline run it on direct paths at `balanced` and `max`. `eco`
never does, even when `UTS_CRYPTO_WORKERS` starts helpers. The desktop tier pipelines both
directions, with eight send entries of 96 packets and eight receive entries of one UDP GRO
train each. The router tier pipelines sends, with eight send entries of 48 packets each.
Its preset sets `PIPE_RX_DEPTH=0`, so the loop reads each UDP train and uses the cipher
helpers to open it. Each built ring runs as many cipher lanes as the level has helpers, at
most two, under bulk traffic and releases its storage when idle. Groups the pipeline does
not take go to the helpers below.

**Groups.** A group is one peer's direct transmit slots from one TUN callback, or the
datagrams of one UDP GRO train under one receive key. It needs at least eight packets and a
first packet of at least 512 bytes; smaller groups, handshakes and DERP go packet by packet
on the loop. The loop reserves the transmit counters. Then the loop and the helpers take two
packets at a time from a shared cursor, and each writes the transport headers and padding
and seals or opens with its own cipher context and a copy of the key. `wg_crypt_group`
returns when every packet is done, and the loop runs replay checks, filtering and callbacks
in order. Helpers own nothing between groups.

**Policy** (`src/wg/wg_workers_policy.c`, asked once per group). The loop's CPU time is
sampled once per 32 ms window; a window in which the loop was on CPU for at least 80% of it
is saturated. One sample answers both whether to start or grow helpers and whether to lend
a send. Every 32 groups the policy checks the helpers' share: if they claimed less than a
sixteenth of the packets, or the kernel preempted the loop at least eight times while it got
less than half the elapsed time on CPU, it stops them for one second. 250 ms after the last
group a timer stops them. Between groups an idle helper polls, then parks on a futex.

**Lent send.** When the last sample was saturated and a sealed group goes to one trusted
direct address, the loop builds the `sendmmsg` and lends it, with the socket, to the first
helper. It reads and filters the next group into 20 spare transmit slots meanwhile. Reaching
slot 20, queueing any other packet or flushing joins the send first. The loop accounts for
the result, retries partial sends and handles backpressure and GSO failure as for its own
sends. After 192 reads in one callback it stops lending, so the callback ends. A lent send
never outlives the TUN callback: the callback's `magic_tx_end` ends it, configuration and
network change call `magic_assert_no_send`, and rebind and close call `magic_assert_idle`,
each of which aborts if one is outstanding.

**Memory.** Each running helper holds a 64 KiB stack and one OpenSSL cipher context, made
when it starts and freed when it stops. The spare slots are 26,240 bytes of `.bss`, padded
to whole pages, touched only while a send is lent and released 10 s after their last use.
Peak memory in KiB for the larger endpoint in each bulk scenario:

| Known / active peers | Default RssAnon / VmHWM | Runtime limit 3 RssAnon / VmHWM |
| --- | --- | --- |
| 1,000 / few | 3,032 / 7,780 | 3,048 / 7,796 |
| 300 / 256 | 2,680 / 7,428 | 2,696 / 7,564 |

**Router.** On a four-core Cortex-A73 SmartOS router, back to back in one session,
10-second iperf3 runs. These figures predate this pass (the policy split and the levels
below) and will be re-measured.

| Client | Sending MB/s | Receiving MB/s | Cores, send / receive | RssAnon |
| --- | ---: | ---: | ---: | ---: |
| Subscale, helpers off | 81 | 102 | 0.98 | |
| Subscale, default | 108–109 | 143–144 | 1.58 / 1.46 | 1,864 kB |
| Tailscale 1.102.3 (Go) | 101–108 | 121–125 | 2.35–2.49 | up to 117,048 kB |

**Desktop.** Until 2026-11-28 the desktop tier pipelined only at `max`, and `balanced` used
the helpers above. Helpers keep pace with the loop only by polling between groups. A profile
of `balanced` on both endpoints put 41–49% of the daemon's samples in the helpers' poll loop,
the sending loop called `sched_yield` 22,000–27,000 times a second while it waited for them,
and all three threads ran at 89–97% of a core. Parking after 128 polls cut that to 1.9 cores but
dropped throughput to 5.6–6.1 Gbit/s. The pipeline's threads block on futexes instead, so
`balanced` now runs it.

Two 4-vCPU VMs (i9-12900H) on one host, kernel TUN, a direct path, `make TIER=desktop`
(f56bad8f) and the stock 1.104.7 client, interleaved in one session. Medians of three 30 s
iperf3 runs, Mbit/s for 1 / 4 streams, then the daemon's cores (CPU seconds per second of
transfer) on the sending / receiving endpoint:

| Client | Forward | Reverse | Cores, send / receive | Peak RssAnon, send / receive |
| --- | ---: | ---: | ---: | ---: |
| Tailscale 1.104.7 (Go) | 7,041 / 7,068 | 6,765 / 6,921 | 2.32–2.44 / 2.24–2.52 | 25,296–30,496 / 24,648–29,044 kB |
| `balanced`, helpers (before) | 5,932 / 6,122 | 5,959 / 6,076 | 2.83–2.84 / 2.84–2.86 | 2,620 / 2,596 kB |
| `balanced`, pipeline (now) | 7,406 / 7,329 | 7,335 / 7,354 | 2.17–2.29 / 1.98–2.03 | 4,096 / 3,112 kB |
| `max` | 7,412 / 7,263 | 7,392 / 7,413 | 2.21–2.30 / 1.95–2.05 | 4,120 / 3,128 kB |
| `eco` | 4,752 / 4,865 | 4,881 / 4,850 | 0.98–0.99 / 0.99 | 2,592 / 2,608 kB |

The extra RssAnon is the desktop send and receive rings; the harness's desktop ceiling
(`memory.Desktop`) is 8,192 kB. Each level returns to one thread within two seconds of the
traffic ending.

# Netstack: lwIP heap, TIME_WAIT, UDP buffers and SOCKS5

A serve upload stall under 16 concurrent chunked uploads through lwIP led to four rules:
- lwIP's heap is divided so ACKs and the next in-order segment always fit. Received data,
  new PCBs and send data each stop at their own limit, and out-of-order data and TIME_WAIT
  PCBs are freed before a packet is refused.
- `TCP_OOSEQ_MAX_PBUFS` covers a full window of 128-byte segments when the receive share
  is available. Admission includes the heap cost of the out-of-order queue node.
- TIME_WAIT follows gVisor. A valid SYN above `rcv_nxt` reopens the four-tuple when a
  matching listener exists. Other SYNs and RSTs are ignored. The nominal timeout is 60 s.
- magicsock sizes both UDP sockets like the reference's `trySetUDPSocketOptions`
  (`SO_RCVBUFFORCE`/`SO_SNDBUFFORCE`, then the capped options), at 1 MiB instead of 7 MiB.
  1 MiB removed every receive drop in the measurements, as 7 MiB did. The kernel default
  dropped up to 4,048 datagrams per stress run. If both attempts to set a buffer fail,
  Subscale continues silently and the reference logs the error for that direction.

Proof: `unit_netstack_tcp` reproduces the heap deadlock, the out-of-order cap and the
TIME_WAIT loop without timing, and each case fails on its parent commit. With the upload
step repeated 15 times, 30 runs each of `serve-http` and `us-serve-http` pass with our
daemon serving, for both the all-ours and the ref-client pairings; then 50 unmodified runs
of each pass in the same pairings. The response-side stall (send data filling the heap)
never appeared. The new `us-bulk` scenario measures 8 parallel 10 MiB echoes through a
subnet route and through SOCKS5.

The SOCKS5 proxy runs up to four dials at once. Further CONNECTs wait in the eight
existing client slots and share the five-second dial deadline. Connections beyond those
slots are closed. The reference uses a five-second dial timeout and accepts connections
until the OS refuses them. `us-bulk` opens its SOCKS5 connections in parallel.

The HTTP proxy (`--outbound-http-proxy-listen`) relays a plain `http://` request to its
origin as one rewritten head, then copies bytes both ways. Header names reach the origin
canonical, as Go's server reads them. The reference passes the request through `httputil.ReverseProxy`, which differs
in what only the origin or a header-inspecting client can see. It writes headers sorted by
name, where ours keeps the client's order. It sends no `User-Agent` when the client sent
none. It adds `Accept-Encoding: gzip` when the client sent none (and no `Range`, and the
method is not HEAD) and decompresses the reply itself. It keeps the upstream connection
alive, where ours sends `Connection: close`. And it rebuilds the response, where ours
passes the origin's bytes through. A router has no use for a response-rewriting proxy, so
Subscale does not carry one. CONNECT tunnels, and so every `https://` request, are
byte-for-byte the same in both. The proxy's own error replies (the 400, CONNECT's 500 and
the 502) carry the reference's headers in its order. Ours closes the client's connection
after each of them and always says so with `Connection: close`, where Go's server writes it.
The reference keeps the connection open after a 400 or 502 when it has read the request
body and the client did not ask to close, and then sends no `Connection` header.

Userspace forwarding has device bounds the reference does not have
(`src/engine/engine_tcp_forward.c`, `engine_udp_forward.c`). TCP forwarding holds
`TCP_FORWARD_FLOWS` (16) flows, pending dials and established relays together, and one
client, identified by its source IP, at most two thirds of them; the reference's Linux caps
are 8192 in-flight SYNs and 2/3 of that per client. UDP forwarding holds
`UDP_FORWARD_FLOWS` (64) flows; the reference has no UDP admission cap. When either table is
full, a new flow evicts the oldest flow of the client holding the most, if that client holds
at least two more than the new flow's client; otherwise a TCP SYN is dropped for the client to
retransmit and a UDP packet is dropped. Duplicate SYNs share the pending dial. Relayed TCP has
no idle timeout, as in the reference, so eviction is what frees a slot held by idle relays.
UDP flows expire after 120 s idle, or 30 s for port 53, as in the reference. Both forwarders
drop IPv4-mapped IPv6 destinations before dialing, as gVisor does.
The UDP forwarder maps local tailnet addresses to IPv4 loopback. With netstack
built, the TCP, UDP and ICMP echo forwarders also handle advertised 4via6 destinations
with kernel TUN. They dial or ping the embedded IPv4 address and reply from the
original IPv6 address. Peer traffic passes the inbound packet filter before
interception. Host-scoped IPv4 targets are refused unless a matching IPv4 address,
CIDR or inclusive range is listed in `TS_4VIA6_ALLOW_LOCAL`.

`TS_DEBUG_NETSTACK_LOOPBACK_PORT` forwards TCP and UDP on the selected Quad100 port
to the host's loopback address of the same family. The built-in handlers keep their
ports. Both features require netstack, which the default router profile omits.

`us-exit` fills the flow table, sends 1,024 additional short flows against Subscale,
checks that an established flow still replies, then checks both idle deadlines. `us-subnet`
checks native IPv4, IPv6 and 4via6 TCP and UDP forwarding. `tun-4via6` compares TCP,
UDP and echo forwarding through kernel TUN, the host-scoped override and Quad100
loopback across both implementations.

SOCKS5 UDP ASSOCIATE uses up to 16 destination slots shared across associations. The
`us-socks5` scenario exercises tailnet, exit-node and Quad100 traffic. LocalAPI and DNS
UDP dials share lwIP's 64 connected socket slots with TCP. They queue at most four
datagrams per socket on the existing lwIP heap. Datagrams must fit in one 1,280-byte
IP packet. The reference's gVisor stack can fragment oversized UDP writes from
the LocalAPI `ts-dial` relay. Subscale drops a write larger than 1,252 bytes
over IPv4 or 1,232 bytes over IPv6 and keeps the relay open.

Subnet echo requests run the system `ping`, at most 20 at once, as the reference does.

The heap and window sizes were measured: `TCP_WND` and `TCP_SND_BUF` of 32 segments gave the
same `us-bulk` and upload times as 16, and `MEM_SIZE` of 384 KiB the same as 512 KiB, while
node1's peak RssAnon fell by 40 to 70 KiB in `us-bulk` and in the 16-upload stress.
