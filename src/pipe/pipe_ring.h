/* Inside the pipeline: each ring's entries, what its threads share with the loop, and the crew
 * of threads that serves a ring. pipe_tx.c and pipe_rx.c own the rings on the loop;
 * pipe_tx_thread.c and pipe_rx_thread.c are the threads' side.
 *
 * Ownership: a thread reads and writes only the ring entry it holds and its own lane. Rings and
 * lanes hold copies (keys, addresses, peer keys), never pointers into loop state; the socket
 * descriptors are pipeline-owned duplicates. The loop drains before closing its socket
 * (wg_lease.h). tools/checks/pipe_shared.py keeps pointer fields out of these
 * structs, other than a lane's cipher and ring and a train's buffer in its own entry. */
#ifndef SUBSCALE_PIPE_RING_H
#define SUBSCALE_PIPE_RING_H
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/udp_batch.h"
#include "magic/magicsock.h"
#include "pipe/pipe.h"
#include "wg/wg.h"
#include "wg/wg_bulk.h"
#include "wg/wg_lease.h"
#include <openssl/types.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
/* Cipher threads per ring. Lane l takes groups l, l + lanes, ...: each entry has one taker
 * only while the lanes divide the ring. */
#ifndef PIPE_LANES
#define PIPE_LANES 2
#endif
/* Groups the send ring holds. */
#ifndef PIPE_TX_DEPTH
#define PIPE_TX_DEPTH 8
#endif
_Static_assert(PIPE_LANES == 1 || PIPE_LANES == 2, "PIPE_LANES must be 1 or 2");
_Static_assert(PIPE_TX_DEPTH > 1 && !(PIPE_TX_DEPTH & (PIPE_TX_DEPTH - 1)),
               "PIPE_TX_DEPTH must be a power of two, 2 or more");
_Static_assert(PIPE_TX_GROUP >= WG_BULK_MIN_PACKETS,
               "PIPE_TX_GROUP must hold the smallest bulk run, WG_BULK_MIN_PACKETS");
enum {
    PIPE_STACK = 128 * 1024,
    PIPE_IDLE_MS = 1000, /* a ring's threads stop this long after its last use */
    /* The longest the loop waits for one group to be sealed and sent or read and opened. A
     * healthy lane takes well under a millisecond; this leaves room for scheduling delays.
     * The sender may wait for socket space for longer. */
    PIPE_GROUP_MS = 20,
    PIPE_JOIN_MS = 50 /* the longest the loop waits for one stopped thread to exit */
};

/* One of a ring's threads: a lane, which takes every lanes-th entry with its own cipher, or the
 * ring's ordered thread, the sender or the reader, with none. The thread frees its cipher and
 * rings done as it exits. A thread that misses PIPE_JOIN_MS is detached and left stranded; the
 * ring is the loop's again only once it rings done. */
enum pipe_thread_state {
    PIPE_THREAD_NONE,
    PIPE_THREAD_LIVE,
    PIPE_THREAD_STRANDED
};
struct pipe_lane {
    // NOLINTNEXTLINE(misc-include-cleaner) -- musl exposes pthread_t through pthread.h.
    pthread_t thread;
    EVP_CIPHER_CTX *cipher;
    void *ring;
    unsigned index;
    _Atomic int done;
    enum pipe_thread_state state;
};
/* The loop's side of a ring's threads. */
struct pipe_crew {
    struct pipe_lane lane[PIPE_LANES], ordered;
    unsigned lanes;         /* lanes wanted */
    uint64_t used;          /* loop_now at the last use */
    struct loop_timer idle; /* the owner sets its callback, which calls pipe_crew_idle */
};
/* Start c->lanes threads running lane, then one running ordered, each given its struct
 * pipe_lane on ring, and arm the idle timer. Returns whether all of them started; the caller
 * stops whichever did. Starts none while a stranded thread still runs. */
int pipe_crew_start(struct pipe_crew *c, void *ring, void *(*lane)(void *),
                    void *(*ordered)(void *));
/* Wait for the ordered thread, or the lanes, to exit and join them, leaving any that miss
 * PIPE_JOIN_MS stranded. Returns whether all exited. */
int pipe_crew_join_ordered(struct pipe_crew *c);
int pipe_crew_join_lanes(struct pipe_crew *c);
/* Whether no thread is stranded, forgetting those that have since exited. */
int pipe_crew_settled(struct pipe_crew *c);
/* The idle timer fired: 1 when PIPE_IDLE_MS passed since c->used, else 0, re-armed. */
int pipe_crew_idle(struct pipe_crew *c);
/* A thread's last step: free its cipher and ring done. */
void pipe_lane_exit(struct pipe_lane *l);

/* The re-entry guard. A drain, a retire and the end of a stream that hands packets over run
 * between enter and leave. enter aborts, in every build, when a drain starts inside any of them
 * or a retire inside a retire: what they call must never drain. */
enum pipe_work {
    PIPE_DRAIN = 1,
    PIPE_RETIRE = 2,
    PIPE_STREAM_END = 4
};
void pipe_enter(enum pipe_work work);
void pipe_leave(enum pipe_work work);

/* A train of stride-byte datagrams from addr, the last one possibly shorter. */
struct pipe_train {
    struct netaddr addr;
    uint8_t *buf; /* its entry's data */
    size_t n, stride;
};
static inline size_t pipe_train_len(const struct pipe_train *t, size_t off)
{
    return t->n - off < t->stride ? t->n - off : t->stride;
}

/* The loop fills an entry and rings plain; lane index % lanes seals it and rings sealed; the
 * sender sends in order and rings sent. The lane takes the key by clearing key_pending, or
 * shutdown clears it first and wipes the unclaimed key. Threads touch only packets below count:
 * the loop reads TUN into the packets past count of the entry at head (pipe_tx_slot), and may
 * still copy them out after publishing it. */
struct pipe_tx_entry {
    _Atomic int plain, sealed, sent, key_pending;
    struct magic_pipe_target to;
    struct wg_lease lease;
    unsigned count, successful, bytes;
    int fd, error, gso_failed;
    uint16_t len[PIPE_TX_GROUP];
    uint8_t packets[PIPE_TX_GROUP][WG_PACKET_SIZE];
};
struct pipe_tx_ring {
    struct pipe_tx_entry entry[PIPE_TX_DEPTH];
    unsigned lanes;
    int socket[NETADDR_SLOTS], interrupt;
    int gso_disabled[NETADDR_SLOTS];
    _Atomic unsigned activity; /* increments with progress, odd during poll */
    _Atomic int stop;
};
/* Close the duplicates after a drain, or when the sender exits. */
void pipe_tx_close_sockets(struct pipe_tx_ring *ring);
void *pipe_tx_seal(void *lane);
void *pipe_tx_send(void *lane);

/* The rings' loop sides, which pipe.c configures, drains and stops. */
void pipe_tx_configure(unsigned lanes);
void pipe_tx_drain(void);
void pipe_tx_close(void);
int pipe_tx_holds(int fd);

#if PIPE_RX_DEPTH
_Static_assert(
    PIPE_RX_DEPTH >= PIPE_LANES && !(PIPE_RX_DEPTH & (PIPE_RX_DEPTH - 1)),
    "PIPE_RX_DEPTH must be 0 or a power of two with an entry for each of the PIPE_LANES");
/* The receive ring. Its threads outlive streams: between streams the reader waits for go and
 * the lanes for their next entry. A stream reads one peer's direct address on one socket with
 * one keypair. The reader fills an entry from the socket and rings ready; lane index % lanes
 * opens it, rings opened and the eventfd ready; the loop hands the entries over in order and
 * rings space. An entry with datagrams but no packets holds datagrams that are not the stream's,
 * which the loop hands to the synchronous path in their place. Told to stop, or when the socket
 * fails, the reader sets the entry's last flag and waits for go. */
struct pipe_rx_entry {
    struct pipe_train in;
    uint64_t ok; /* bit j: packet j opened */
    int64_t rxq_drops;
    int read_error;
    unsigned packets;
    int last;
    _Atomic int space, ready, opened;
    uint8_t data[UDP_BATCH_TRAIN];
};
struct pipe_rx_ring {
    struct pipe_rx_entry entry[PIPE_RX_DEPTH];
    struct netaddr addr;
    /* The stream's receive key, which the loop may wipe while a stranded lane still reads it. */
    _Atomic uintptr_t key[WG_KEY_SIZE / sizeof(uintptr_t)];
    uint32_t receiver;
    unsigned head, lanes;           /* head: the reader's next entry */
    int fd, ready, interrupt, seed; /* seed: the loop filled entry head with the first train */
    _Atomic int go, stop_read, quit, notified;
};
/* Of in, the number of datagrams that are transport messages for ring's keypair from its
 * address, or 0 when any is not. */
unsigned pipe_rx_classify(const struct pipe_rx_ring *ring, const struct pipe_train *in);
/* Copy key into the ring. */
void pipe_rx_set_key(struct pipe_rx_ring *ring, const uint8_t key[WG_KEY_SIZE]);
void *pipe_rx_read(void *lane);
void *pipe_rx_open(void *lane);
/* Add one to the eventfd fd; notify does so to ready unless it is already rung. */
void pipe_rx_signal(int fd);
void pipe_rx_notify(struct pipe_rx_ring *ring);

void pipe_rx_configure(unsigned lanes, const struct pipe_host *host);
void pipe_rx_close(void);
void pipe_rx_forget(uint32_t local);
int pipe_rx_holds(int fd);
#else
static inline void pipe_rx_configure(unsigned lanes, const struct pipe_host *host)
{
    (void)lanes;
    (void)host;
}
static inline int pipe_rx_holds(int fd)
{
    (void)fd;
    return 0;
}
static inline void pipe_rx_forget(uint32_t local)
{
    (void)local;
}
#endif
#endif
