/* PingRequest intake, as controlclient.Direct: each new URL is handed on once, in
 * order, with its c2n payload decoded, from a timer outside protocol dispatch.
 * Ported from Tailscale control/controlclient/direct.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/base64.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "control/control.h"
#include "control/control_internal.h"
#include "netmap/netmap.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>

struct ping_entry {
    char url[CONTROL_PING_URL_MAX], types[64];
    struct netaddr ip;
    uint8_t payload[CONTROL_PING_PAYLOAD];
    uint8_t *large_payload;
    size_t payload_len;
    uint8_t noise, log;
};
/* Requests waiting to be handed on, oldest at head. The last one stored keeps its URL
 * for isUniquePingRequest after it leaves the queue. */
static struct {
    struct loop_timer deliver;
    struct ping_entry q[CONTROL_PING_QUEUE];
    uint8_t head, count, last;
} control_ping_queue;

static void release_payload(struct ping_entry *e)
{
    if (UTS_HAS_C2N && UTS_HAS_DEBUG && e->large_payload) {
        munmap(e->large_payload, NETMAP_C2N_REQUEST_MAX);
        e->large_payload = NULL;
    }
}
static void deliver(struct loop_timer *t)
{
    (void)t;
    for (; control_ping_queue.count; control_ping_queue.count--) {
        struct ping_entry *e = &control_ping_queue.q[control_ping_queue.head];
        if (UTS_HAS_C2N && control_map_parsing() && !strcmp(e->types, "c2n"))
            return;
        uint8_t *payload = e->large_payload ? e->large_payload : e->payload;
        const struct control_ping pr = {e->url,         e->types, &e->ip, payload,
                                        e->payload_len, e->noise, e->log};
        if (control_offer_ping(&pr))
            return;
        if (!control_ping_queue.count) /* the callback changed identity */
            return;
        release_payload(e);
        control_ping_queue.head = (uint8_t)((control_ping_queue.head + 1) % CONTROL_PING_QUEUE);
    }
}
void control_ping_reset(void)
{
    loop_timer_stop(&control_ping_queue.deliver);
    for (size_t i = 0; i < CONTROL_PING_QUEUE; i++)
        release_payload(&control_ping_queue.q[i]);
    control_ping_queue.head = control_ping_queue.count = 0;
    control_ping_queue.last = CONTROL_PING_QUEUE;
}
void control_ping_resume(void)
{
    if (!control_ping_queue.count)
        return;
    control_ping_queue.deliver.cb = deliver;
    loop_timer_set(&control_ping_queue.deliver, 0);
}
static int copy(char *out, size_t cap, const char *s)
{
    return fmt(out, cap, "%s", s) >= cap;
}
static void decode_payload(struct ping_entry *e, const struct netmap_ping *pr)
{
    e->payload_len = 0;
    uint8_t *out = e->payload;
    size_t cap = sizeof e->payload;
    if (UTS_HAS_C2N && UTS_HAS_DEBUG && !strcmp(e->types, "c2n") &&
        pr->payload_len > 4 * ((sizeof e->payload + 2) / 3)) {
        cap = NETMAP_C2N_REQUEST_MAX;
        void *mapping = mmap(NULL, cap, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (mapping == MAP_FAILED)
            return;
        out = e->large_payload = mapping;
    }
    if (base64_decode(out, cap, pr->payload, pr->payload_len, &e->payload_len)) {
        release_payload(e);
        e->payload_len = 0;
    }
}
void control_ping_take(void)
{
    struct netmap_ping pr;
    if (!control_logged_in() || !netmap_ping(control_netmap(), &pr) || !*pr.url)
        return;
    if (control_ping_queue.last < CONTROL_PING_QUEUE &&
        !strcmp(pr.url, control_ping_queue.q[control_ping_queue.last].url))
        return;
    if (control_ping_queue.count == CONTROL_PING_QUEUE) {
        log_printf("control: PingRequest dropped: %d already waiting", CONTROL_PING_QUEUE);
        return;
    }
    size_t at = (control_ping_queue.head + control_ping_queue.count) % CONTROL_PING_QUEUE;
    struct ping_entry *e = &control_ping_queue.q[at];
    if (copy(e->url, sizeof e->url, pr.url) || copy(e->types, sizeof e->types, pr.types) ||
        strlen(pr.ip) >= 64) {
        log_printf("control: PingRequest field too long");
        return;
    }
    (void)netaddr_parse(&e->ip, pr.ip);
    decode_payload(e, &pr);
    e->noise = (uint8_t)pr.url_is_noise;
    e->log = (uint8_t)pr.log;
    control_ping_queue.last = (uint8_t)at;
    control_ping_queue.count++;
    control_ping_resume();
}
