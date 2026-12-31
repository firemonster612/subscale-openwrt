/* magicsock's batched UDP: WireGuard packets the engine builds in transmit slots wait
 * here until magic_flush sends them, grouped by address, in one sendmmsg per family
 * with UDP segmentation; receives read whole UDP_GRO trains and split them. After
 * Tailscale wgengine/magicsock (sendUDPBatch, receiveIP) and net/batching/conn_linux.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/feature.h"
#include "base/flag_env.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/pages.h"
#include "base/udp_batch.h"
#include "magic/magic_internal.h"
#include "magic/magic_net_internal.h"
#include "magic/magic_path.h"
#include "magic/magicsock.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "proto/geneve.h"
#include "proto/stun.h"
#include "wg/wg_bulk.h"
#include "wg/wg_lease.h"
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
enum {
    TX_BYTES = MAGIC_TX_BATCH * MAGIC_TX_SLOT,
    NO_MSG = 0xff
};
_Static_assert((size_t)TX_BYTES <= (size_t)UDP_BATCH_TRAIN,
               "the transmit slots share the train buffer");
/* The transmit slots while the engine fills a batch, the receive train otherwise. Pages
 * cost RSS only once traffic reaches them. Pad the receive capacity to a whole page. */
static _Alignas(PAGES_MIN_SIZE) uint8_t io[UDP_BATCH_TRAIN + 1];
_Static_assert(sizeof io % PAGES_MIN_SIZE == 0, "an idle discard releases all of io");

struct tx_entry {
    struct path *path;
    struct magic_addr to;
    const uint8_t *pkt;
    uint16_t len;
    uint8_t derp; /* a DERP copy went out, so a UDP failure drops nothing */
    uint8_t pending, msg;
    uint8_t head[GENEVE_FIXED_HEADER_SIZE];
};
static struct {
    struct tx_entry e[MAGIC_TX_BATCH];
    unsigned n;
    uint8_t gso[NETADDR_SLOTS]; /* UDP_SEGMENT works on the family's socket */
    uint8_t never_equal_tail, disable_gso, disable_gro;
} tx;
static struct udp_batch batch;
#ifndef UTS_OMIT_CLIENTMETRICS
void magic_udp_send_error(int relayed)
{
    metric_change(SEND_UDP_ERROR, !relayed);
    metric_change(SEND_PEER_RELAY_ERROR, relayed);
}
#endif
static uint32_t rxq_drops[NETADDR_SLOTS];
void magic_udp_rx_reset(enum netaddr_slot slot)
{
    rxq_drops[slot] = 0;
}
void magic_udp_rx_metrics(int family, int64_t drops, int error)
{
    if (error == EHOSTUNREACH || error == ENETUNREACH)
        metric_inc(RECV_UDP_REACHABILITY);
    else if (error == EADDRNOTAVAIL)
        metric_inc(RECV_UDP_UNKNOWN);
    else if (!error && drops >= 0 && family) {
        uint32_t *previous = &rxq_drops[netaddr_slot(family)];
        if (*previous == (uint32_t)drops)
            return;
        metric_change(UDP_RXQ_OVERFLOWS, (uint32_t)((uint32_t)drops - *previous));
        *previous = (uint32_t)drops;
    }
}
/* The bytes magic_flush delivered to one path, reported once per run of its entries. */
static struct {
    const struct path *path;
    size_t bytes;
} delivered;

static int io_busy(void)
{
    return tx.n != 0;
}
static struct pages_idle io_idle = {.memory = io, .len = sizeof io, .busy = io_busy};
#if WG_CRYPTO_WORKERS
/* A second slot set the loop fills while a helper sends from the first. Padded to whole
 * pages so an idle discard releases all of it; busy while any slot is queued. */
enum {
    SPARE_SLOTS = 20,
    SPARE_BYTES = SPARE_SLOTS * MAGIC_TX_SLOT
};
static _Alignas(PAGES_MIN_SIZE)
    uint8_t spare[(SPARE_BYTES + PAGES_MIN_SIZE - 1) / PAGES_MIN_SIZE * PAGES_MIN_SIZE];
static struct pages_idle spare_idle = {.memory = spare, .len = sizeof spare, .busy = io_busy};
static int use_spare;
static struct wg_udp_send submitted;
#endif

/* A batch starts at slot 0, so the set it fills is touched once there rather than per slot;
 * after the spare set, io's first slot in the batch is SPARE_SLOTS. */
uint8_t *magic_tx_slot(unsigned i)
{
    unsigned first_io = 0;
#if WG_CRYPTO_WORKERS
    if (i == SPARE_SLOTS)
        magic_join_bulk();
    if (use_spare && i < SPARE_SLOTS) {
        if (!i)
            pages_idle_touch(&spare_idle);
        return spare + (size_t)i * MAGIC_TX_SLOT;
    }
    if (use_spare)
        first_io = SPARE_SLOTS;
#endif
    if (i == first_io)
        pages_idle_touch(&io_idle);
    return io + (size_t)i * MAGIC_TX_SLOT;
}
int magic_rx_writable(const uint8_t *p)
{
    return (uintptr_t)p - (uintptr_t)io < UDP_BATCH_TRAIN;
}

int magic_tx_queue(struct path *p, const uint8_t *pkt, size_t n, int derp)
{
    size_t off = (uintptr_t)pkt - (uintptr_t)io;
#if WG_CRYPTO_WORKERS
    size_t alt = (uintptr_t)pkt - (uintptr_t)spare;
    if (alt < SPARE_BYTES)
        off = alt;
#endif
    enum netaddr_slot slot = netaddr_slot(p->best.addr.ap.family);
    if (off >= TX_BYTES || off % MAGIC_TX_SLOT || magic_socket_fd(slot) < 0)
        return 1;
    if (tx.n == MAGIC_TX_BATCH)
        magic_flush();
    struct tx_entry *e = tx.e + tx.n;
    *e = (struct tx_entry){p, p->best.addr, pkt, (uint16_t)n, (uint8_t)derp, 1, NO_MSG, {0}};
    const struct geneve_header h = {
        .vni = p->best.addr.vni, .protocol = GENEVE_PROTOCOL_WIREGUARD, .vni_set = 1};
    if (p->best.addr.vni && geneve_encode(e->head, sizeof e->head, &h))
        return 1;
    tx.n++;
    return 0;
}

static void report_delivered(void)
{
    if (delivered.bytes)
        magic_wireguard_sent(&delivered.path->node, delivered.bytes);
    delivered.bytes = 0;
}
/* As endpoint.send: a DERP copy that went out makes the send a success. */
static void finish_entry(struct tx_entry *e, int error)
{
    e->pending = 0;
    if (!error || e->derp) {
        if (e->path != delivered.path)
            report_delivered();
        delivered.path = e->path;
        delivered.bytes += e->len;
    }
    if (error) {
        if (!e->to.vni)
            metric_inc(SEND_UDP_ERROR);
        if (!e->derp)
            metrics_add(METRIC_DROP_OUT_ERROR, 1);
    }
    magic_udp_sent(e->path, &e->to, e->len, error);
}
static int same_group(const struct tx_entry *a, const struct tx_entry *b)
{
    return b->pending && b->msg == NO_MSG && magic_addr_equal(&a->to, &b->to);
}
/* Lay the family's pending entries out as messages, address by address in order of
 * first appearance, each address's datagrams in queue order. */
static void build(enum netaddr_slot slot)
{
    udp_batch_reset(&batch);
    batch.gso = tx.gso[slot];
    batch.sentinel = tx.never_equal_tail;
    for (unsigned i = 0; i < tx.n; i++)
        tx.e[i].msg = NO_MSG;
    for (unsigned i = 0; i < tx.n; i++) {
        struct tx_entry *e = tx.e + i;
        if (!e->pending || netaddr_slot(e->to.ap.family) != slot || e->msg != NO_MSG)
            continue;
        size_t count = 0;
        for (unsigned j = i; j < tx.n; j++)
            count += (size_t)same_group(e, tx.e + j);
        udp_batch_to(&batch, &e->to.ap, count);
        for (unsigned j = i; j < tx.n; j++) {
            struct tx_entry *d = tx.e + j;
            if (same_group(e, d))
                d->msg = (uint8_t)udp_batch_add(&batch, d->head, d->to.vni ? sizeof d->head : 0,
                                                d->pkt, d->len);
        }
    }
    udp_batch_end(&batch);
}
#if WG_CRYPTO_WORKERS
void magic_pipe_fallback(const struct netaddr *addr, uint8_t *buf, size_t n, size_t stride)
{
    struct magic_src src = {.addr = *addr};
    for (size_t off = 0; off < n; off += stride) {
        uint8_t *pkt = buf + off;
        size_t len = n - off < stride ? n - off : stride;
        struct stun_packet stun;
        if (stun_packet_parse(&stun, pkt, len))
            magic_stun_input(&stun, addr);
        else
            magic_input(&src, pkt, len);
    }
}
int magic_udp_pipe_target(struct magic_pipe_target *target)
{
    if (tx.n)
        return 0;
    enum netaddr_slot slot = netaddr_slot(target->addr.family);
    target->fd = magic_socket_fd(slot);
    target->gso = tx.gso[slot];
    target->sentinel = tx.never_equal_tail;
    return target->fd >= 0;
}
int magic_submit_bulk(unsigned eligible)
{
    if (!eligible || eligible != tx.n)
        return 0;
    struct tx_entry *first = tx.e;
    if (!magic_best_direct(first->path, loop_now()))
        return 0;
    for (unsigned i = 0; i < tx.n; i++) {
        const struct tx_entry *e = tx.e + i;
        if (e->derp || e->to.vni || e->path != first->path || !magic_addr_equal(&e->to, &first->to))
            return 0;
    }
    if (!wg_lease_send_ready(&first->path->node, NULL))
        return 0;
    enum netaddr_slot slot = netaddr_slot(first->to.ap.family);
    build(slot);
    submitted = (struct wg_udp_send){.fd = magic_socket_fd(slot), .batch = &batch};
    if (!wg_workers_send(&submitted)) {
        submitted.batch = NULL;
        return 0;
    }
    use_spare = !use_spare;
    return 1;
}
void magic_join_bulk(void)
{
    if (submitted.batch)
        magic_flush();
}
void magic_assert_no_send(void)
{
    if (wg_lease_enabled()) {
        magic_join_bulk();
        return;
    }
    if (submitted.batch)
        abort();
}
void magic_assert_idle(void)
{
    wg_lease_recall();
    for (enum netaddr_slot slot = NETADDR_V4; slot < NETADDR_SLOTS; slot++)
        if (wg_lease_holds(magic_socket_fd(slot)))
            abort();
    magic_assert_no_send();
}
void magic_tx_end(void)
{
    magic_flush();
    use_spare = 0;
}
#endif
/* Messages [from, to) went out, or failed with error. */
static void finish(unsigned from, unsigned to, int error)
{
    for (unsigned i = 0; i < tx.n; i++) {
        struct tx_entry *e = tx.e + i;
        if (e->pending && e->msg != NO_MSG && e->msg >= from && e->msg < to)
            finish_entry(e, error);
    }
}
/* Each message has an entry, and each destination's messages are contiguous. */
static unsigned destination_end(unsigned first)
{
    const struct tx_entry *entry = tx.e;
    while (entry->msg != first)
        entry++;
    unsigned end = first + 1;
    for (const struct tx_entry *e = entry + 1; e < tx.e + tx.n; e++)
        if (e->msg != NO_MSG && e->msg >= end && magic_addr_equal(&e->to, &entry->to))
            end = e->msg + 1;
    return end;
}
static int send_messages(int fd, unsigned start)
{
#if WG_CRYPTO_WORKERS
    if (submitted.batch) {
        submitted.batch = NULL;
        errno = submitted.error;
        return submitted.sent;
    }
#endif
    return fd < 0 ? (errno = EAFNOSUPPORT, -1) : udp_batch_send(fd, &batch, start);
}
/* EIO: the device lacks the checksum offload UDP_SEGMENT needs. */
static void disable_gso(enum netaddr_slot slot)
{
    char addr[MAGIC_ADDR_TEXT];
    struct netaddr any = {.family = (uint8_t)netaddr_slot_family(slot),
                          .port = magic_socket_port(slot)};
    netaddr_format_port(&any, addr, sizeof addr);
    log_printf("magicsock: disabled UDP GSO on %s, NIC(s) may not support checksum offload", addr);
    tx.gso[slot] = 0;
}
#if WG_CRYPTO_WORKERS
void magic_pipe_disable_gso(const struct magic_pipe_target *to)
{
    enum netaddr_slot slot = netaddr_slot(to->addr.family);
    if (tx.gso[slot] && to->fd == magic_socket_fd(slot))
        disable_gso(slot);
}
#endif
/* Give a blocked peer the same EAGAIN outcome as a synchronous write timeout. */
static void wait_for_pipeline(enum netaddr_slot slot)
{
    if (!wg_lease_enabled())
        return;
    for (unsigned i = 0; i < tx.n; i++) {
        struct tx_entry *e = tx.e + i;
        if (!e->pending || netaddr_slot(e->to.ap.family) != slot ||
            wg_lease_send_ready(&e->path->node, NULL))
            continue;
        for (unsigned j = i; j < tx.n; j++) {
            struct tx_entry *d = tx.e + j;
            if (d->pending && d->path == e->path && netaddr_slot(d->to.ap.family) == slot)
                finish_entry(d, EAGAIN);
        }
    }
}
/* Send one family's pending entries. Returns 1 to rebuild them after turning
 * segmentation off, as WriteBatchTo retries when ShouldDisableUDPGSO. */
static int send_family(enum netaddr_slot slot, uint64_t *deadline)
{
#if WG_CRYPTO_WORKERS
    if (!submitted.batch)
#endif
    {
        wait_for_pipeline(slot);
        build(slot);
    }
    for (unsigned k = 0; k < batch.n;) {
        int fd = magic_socket_fd(slot);
        int sent = send_messages(fd, k);
        if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (loop_wait_writable(fd, deadline))
                continue;
            finish(k, batch.n, EAGAIN);
            break;
        }
        if (sent < 0 && errno == EIO && batch.gso) {
            disable_gso(slot);
            return 1;
        }
        unsigned end = sent < 0 ? destination_end(k) : k + (unsigned)sent;
        finish(k, end, sent < 0 ? errno : 0);
        k = end;
    }
    return 0;
}
void magic_flush(void)
{
    if (!tx.n)
        return;
    uint64_t deadline = 0;
    enum netaddr_slot first = NETADDR_V4, end = NETADDR_SLOTS;
#if WG_CRYPTO_WORKERS
    if (submitted.batch) {
        wg_workers_wait_send();
        first = netaddr_slot(tx.e[0].to.ap.family);
        end = first + 1;
    }
#endif
    for (enum netaddr_slot slot = first; slot < end; slot++)
        while (send_family(slot, &deadline))
            ;
    report_delivered();
    tx.n = 0;
}
void magic_udp_close(void)
{
    magic_tx_end();
    pages_idle_stop(&io_idle);
#if WG_CRYPTO_WORKERS
    pages_idle_stop(&spare_idle);
#endif
}

/* tryEnableUDPOffload for one bound socket. */
void magic_udp_offload(enum netaddr_slot slot)
{
    int fd = magic_socket_fd(slot);
    if (fd < 0)
        return;
    tx.gso[slot] = !flag_env_bool("TS_DEBUG_DISABLE_UDP_GSO") && !tx.disable_gso &&
        udp_batch_gso_supported(fd);
    (void)udp_batch_gro_enable(fd, !flag_env_bool("TS_DEBUG_DISABLE_UDP_GRO") && !tx.disable_gro);
}
/* The disable-udp-gso, disable-udp-gro and never-gso-equal-tail node attributes. A
 * change to the first two re-applies the socket options, where Go rebinds. */
void magic_udp_knobs(const struct netmap *nm, const struct nm_node *self)
{
    int gso = netmap_node_has_cap(nm, self, "disable-udp-gso");
    int gro = netmap_node_has_cap(nm, self, "disable-udp-gro");
    tx.never_equal_tail = (uint8_t)netmap_node_has_cap(nm, self, "never-gso-equal-tail");
    if (!MAGIC_UDP_ENABLED || (gso == tx.disable_gso && gro == tx.disable_gro))
        return;
    tx.disable_gso = (uint8_t)gso;
    tx.disable_gro = (uint8_t)gro;
    log_printf("magicsock: UDP offload knobs changed (DisableUDPGRO=%s DisableUDPGSO=%s); "
               "rebinding",
               gro ? "true" : "false", gso ? "true" : "false");
    magic_flush();
    for (enum netaddr_slot slot = NETADDR_V4; slot < NETADDR_SLOTS; slot++)
        magic_udp_offload(slot);
    for (struct path *p = NULL; (p = magic_path_next(p));)
        magic_path_clear_best(p);
    magic_restun("udp-offload-knobs-changed");
}

/* Datagrams one readiness pass handles before yielding to the loop. */
enum {
    RX_PASS = 64
};
void magic_udp_ready(struct loop_fd *f, uint32_t events)
{
    (void)events;
    if (magic_socket_lent(f))
        return;
    magic_flush(); /* io is about to hold received datagrams */
    pages_idle_touch(&io_idle);
    for (unsigned handled = 0; handled < RX_PASS;) {
        struct magic_src src = {0};
        size_t size;
        int64_t drops = -1;
        ssize_t got = udp_batch_recv(f->fd, io, UDP_BATCH_TRAIN, &src.addr, &size,
                                     UTS_HAS_CLIENTMETRICS ? &drops : NULL);
        if (UTS_HAS_CLIENTMETRICS && (got < 0 || drops >= 0))
            magic_udp_rx_metrics(src.addr.family, drops, got < 0 ? errno : 0);
        if (got < 0)
            return;
        size_t n = (size_t)got;
        handled += n ? (unsigned)((n + size - 1) / size) : 1;
#if WG_CRYPTO_WORKERS
        if ((wg_lease_enabled() || wg_workers_enabled()) && n && magic_train(&src, io, n, size)) {
            if (magic_socket_lent(f))
                return;
            continue;
        }
#endif
        for (size_t off = 0; off < n; off += size) {
            const uint8_t *p = io + off;
            size_t len = n - off < size ? n - off : size;
            struct stun_packet stun;
            if (stun_packet_parse(&stun, p, len))
                magic_stun_input(&stun, &src.addr);
            else
                magic_input(&src, p, len);
        }
    }
}
