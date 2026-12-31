/* Admit PeerAPI connections to the fixed request slots. One peer holds at most
 * PEERAPI_PEER_CONNECTIONS; a connection without a slot waits here unread and
 * moves into the next slot its peer may take, oldest first; when the waiting
 * room is full too, the listeners pause and the rest wait in the listen
 * backlog. The reference serves every connection at once (docs/parity/peerapi.md). */
#include "base/loop.h"
#include "base/netaddr.h"
#include "conn/conn.h"
#include "netmap/netmap.h"
#include "peerapi/peerapi_internal.h"
#include <stddef.h>
#include <stdint.h>

static struct peerapi_waiting {
    struct conn stream;
    struct netaddr remote;
    uint64_t deadline; /* zero: free */
} peerapi_waiting_conns[PEERAPI_WAITING];
static struct loop_timer peerapi_waiting_timer;

/* Arm the timer for the oldest waiting connection; pause the listeners while full. */
static void update(void)
{
    uint64_t first = 0;
    unsigned used = 0;
    for (unsigned i = 0; i < PEERAPI_WAITING; i++) {
        uint64_t deadline = peerapi_waiting_conns[i].deadline;
        used += deadline != 0;
        if (deadline && (!first || deadline < first))
            first = deadline;
    }
    uint64_t now = loop_now();
    if (first)
        loop_timer_set(&peerapi_waiting_timer, first > now ? first - now : 0);
    else
        loop_timer_stop(&peerapi_waiting_timer);
    peerapi_listeners(used == PEERAPI_WAITING ? conn_pause : conn_resume);
}
static void drop(struct peerapi_waiting *w)
{
    conn_close(&w->stream);
    w->deadline = 0;
}
/* The header deadline runs while a connection waits. */
static void expire(struct loop_timer *t)
{
    (void)t;
    uint64_t now = loop_now();
    for (unsigned i = 0; i < PEERAPI_WAITING; i++)
        if (peerapi_waiting_conns[i].deadline && peerapi_waiting_conns[i].deadline <= now)
            drop(&peerapi_waiting_conns[i]);
    update();
}
/* A waiting stream stays unread; only an error (HUP alone) ends it early. */
static void wait_ready(struct conn *stream, unsigned events)
{
    if (events != CONN_HUP)
        return;
    drop(container_of(stream, struct peerapi_waiting, stream));
    update();
}
struct conn *peerapi_accept(struct conn_listener *listener, const struct netaddr *source)
{
    (void)listener;
    const struct nm_node *peer = peerapi_peer(source);
    if (!peer)
        return CONN_REFUSE;
    uint64_t deadline = loop_now() + PEERAPI_HEADER_MS;
    struct peerapi_conn *c = peerapi_slot(peer);
    if (c)
        return peerapi_start(c, source, deadline);
    for (unsigned i = 0; i < PEERAPI_WAITING; i++) {
        struct peerapi_waiting *w = &peerapi_waiting_conns[i];
        if (w->deadline)
            continue;
        *w = (struct peerapi_waiting){
            .stream.ready = wait_ready, .remote = *source, .deadline = deadline};
        peerapi_waiting_timer.cb = expire;
        update();
        return &w->stream;
    }
    return NULL;
}
void peerapi_admit_next(void)
{
    struct peerapi_waiting *next = NULL;
    struct peerapi_conn *slot = NULL;
    for (unsigned i = 0; i < PEERAPI_WAITING; i++) {
        struct peerapi_waiting *w = &peerapi_waiting_conns[i];
        const struct nm_node *peer = w->deadline ? peerapi_peer(&w->remote) : NULL;
        struct peerapi_conn *c = peer ? peerapi_slot(peer) : NULL;
        if (c && (!next || w->deadline < next->deadline)) {
            next = w;
            slot = c;
        }
    }
    if (!next)
        return;
    struct conn *stream = peerapi_start(slot, &next->remote, next->deadline);
    next->deadline = 0;
    conn_move(stream, &next->stream);
    update();
}
void peerapi_admit_reconfig(void)
{
    for (unsigned i = 0; i < PEERAPI_WAITING; i++)
        if (peerapi_waiting_conns[i].deadline && !peerapi_peer(&peerapi_waiting_conns[i].remote))
            drop(&peerapi_waiting_conns[i]);
    update();
}
