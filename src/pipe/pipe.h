/* The bulk pipeline for one direct UDP peer in the desktop and router tiers
 * (UTS_DATAPATH_PIPELINE). Sending, the TUN callback hands each run of packets to a ring and
 * returns; cipher threads seal it and a sender thread sends the groups in ring order. Receiving,
 * a reader thread takes the peer's UDP socket and cipher threads open what it reads; the loop
 * hands the opened packets to WireGuard in ring order. Without the pipeline the functions below
 * do nothing, so callers need no #if. */
#ifndef SUBSCALE_PIPE_H
#define SUBSCALE_PIPE_H
#include "base/netaddr.h"
#include "magic/magicsock.h"
#include "wg/wg.h"
#include "wg/wg_bulk.h"
#include <stddef.h>
#include <stdint.h>
/* Maximum number of packets staged in one send entry. */
#ifndef PIPE_TX_GROUP
#define PIPE_TX_GROUP (2 * MAGIC_TX_BATCH)
#endif
/* Zero leaves socket reads and decryption on the helper path. */
#ifndef PIPE_RX_DEPTH
#define PIPE_RX_DEPTH 8
#endif
struct magic_pipe_target;
struct wg_work;
/* The engine's side of receiving: the device opened packets go to, the endpoint WireGuard
 * gets for a UDP address, and its work before and after each batch the loop hands over. */
struct pipe_host {
    struct wg *wg;
    const struct wg_endpoint *(*endpoint)(const struct netaddr *addr);
    void (*tick)(void);
    void (*changed)(void);
};
#ifdef UTS_DATAPATH_PIPELINE
/* Run with up to helpers cipher threads per ring, 0 for none. host may be NULL with 0. */
void pipe_configure(unsigned helpers, const struct pipe_host *host);
/* Finish everything in flight, stop every thread and run with none. */
void pipe_stop(void);
/* Finish every group in flight in both directions and stop receiving. */
void pipe_drain(void);
/* Whether bulk groups may go to the pipeline, or it has a send ring running. */
int pipe_enabled(void);
int pipe_sending(void);
/* Queue jobs[0, count), plaintext in each job's slot after WG_HEADER_SIZE, for p over the
 * direct path to. A job already in its pipe_tx_slot is not copied. Returns 0, taking nothing,
 * when the pipeline cannot take them now. */
int pipe_send(struct wg *w, struct wg_peer *p, struct wg_work *jobs, unsigned count,
              const struct magic_pipe_target *to);
/* Where the k-th packet of the next run would sit in the group being filled, or in the next
 * free group, so pipe_send need not copy it; NULL when there is none. The loop owns the slot
 * until it passes it to pipe_send. The contents survive until pipe_send returns, even when
 * pipe_send takes nothing, so the caller can copy them elsewhere. */
uint8_t *pipe_tx_slot(unsigned k);
/* Hand the group being filled to the cipher threads. */
void pipe_publish(void);
/* Whether count new entries fit, retiring older entries within one wait deadline if needed. */
int pipe_tx_room(unsigned count);
/* Wait for the queued sends to this peer, or to addr if peer is NULL. Returns 0 when the
 * destination still has a send pending after the wait. */
int pipe_tx_ready(const struct node_public *peer, const struct netaddr *addr);
#else
static inline void pipe_configure(unsigned helpers, const struct pipe_host *host)
{
    (void)helpers;
    (void)host;
}
static inline void pipe_stop(void)
{
}
static inline void pipe_drain(void)
{
}
static inline int pipe_enabled(void)
{
    return 0;
}
static inline int pipe_sending(void)
{
    return 0;
}
static inline int pipe_send(struct wg *w, struct wg_peer *p, struct wg_work *jobs, unsigned count,
                            const struct magic_pipe_target *to)
{
    (void)w;
    (void)p;
    (void)jobs;
    (void)count;
    (void)to;
    return 0;
}
static inline uint8_t *pipe_tx_slot(unsigned k)
{
    (void)k;
    return NULL;
}
static inline void pipe_publish(void)
{
}
#endif
#if defined(UTS_DATAPATH_PIPELINE) && PIPE_RX_DEPTH
/* Start receiving from from's UDP socket with the train buf[0, n) of stride-byte datagrams
 * the loop just read. Returns 0 when the train is not bulk transport for one direct peer. */
int pipe_receive(const struct netaddr *from, const uint8_t *buf, size_t n, size_t stride);
#else
static inline int pipe_receive(const struct netaddr *from, const uint8_t *buf, size_t n,
                               size_t stride)
{
    (void)from;
    (void)buf;
    (void)n;
    (void)stride;
    return 0;
}
#endif
#endif
