/* Admit served streams to Serve's SERVE_CONNS slots and free them. Funnel streams share at
 * most SERVE_FUNNEL_CONNS slots, one Funnel source at most SERVE_FUNNEL_SOURCE_CONNS, and a
 * newcomer that finds its share or the pool full evicts the oldest pending stream there. */
#include "base/fmt.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/resolve.h"
#include "serve/serve_internal.h"
#include "serve/serve_tls.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

/* Who holds each slot. opened orders admissions, so the oldest pending stream goes first. */
static struct serve_slot {
    struct serve_stream *stream;
    uint64_t opened;
    struct netprefix source; /* a Funnel stream's client */
    uint8_t funnel;
} serve_slots[SERVE_CONNS];
static uint64_t serve_slots_opened;

/* A Funnel client's source: its IPv4 address, or its IPv6 /64, which one host can fill. */
static struct netprefix funnel_source(const struct netaddr *client)
{
    struct netaddr a = *client;
    netaddr_unmap(&a);
    struct netprefix p = prefix_host(&a);
    if (p.family == AF_INET6) {
        p.bits = 64;
        p = prefix_masked(&p);
    }
    return p;
}
static int older(const struct serve_slot *t, const struct serve_slot *than)
{
    return !than || t->opened < than->opened;
}
/* The slots as a newcomer sees them: a free one, the oldest pending stream overall and
 * among Funnel streams, and how many are taken, by Funnel, and by the newcomer's source. */
struct serve_census {
    struct serve_slot *free, *oldest, *oldest_funnel;
    unsigned used, funnel, source;
};
static struct serve_census census(const struct serve_slot *want)
{
    struct serve_census n = {0};
    for (unsigned i = 0; i < SERVE_CONNS; i++) {
        struct serve_slot *t = &serve_slots[i];
        if (!t->stream) {
            if (!n.free)
                n.free = t;
            continue;
        }
        n.used++;
        n.funnel += t->funnel;
        n.source += want->funnel && t->funnel && prefix_equal(&t->source, &want->source);
        if (!t->stream->pending)
            continue;
        if (older(t, n.oldest))
            n.oldest = t;
        if (t->funnel && older(t, n.oldest_funnel))
            n.oldest_funnel = t;
    }
    return n;
}
/* A slot for want, evicting a pending stream when its share or the pool is full, or NULL. */
static struct serve_slot *admit(const struct serve_slot *want)
{
    struct serve_census n = census(want);
    if (want->funnel && n.source >= SERVE_FUNNEL_SOURCE_CONNS)
        return NULL;
    struct serve_slot *victim;
    if (want->funnel && n.funnel >= SERVE_FUNNEL_CONNS)
        victim = n.oldest_funnel;
    else if (!n.free)
        victim = n.oldest;
    else
        return n.free;
    static int limit_logged;
    if (!limit_logged) {
        log_printf("serve: connection limit reached (%u, %u for Funnel)", SERVE_CONNS,
                   SERVE_FUNNEL_CONNS);
        limit_logged = 1;
    }
    if (!victim)
        return NULL;
    /* A pending stream's deadline closes it, which frees its slot. */
    struct loop_timer *deadline = &victim->stream->timer;
    loop_timer_stop(deadline);
    deadline->cb(deadline);
    return victim->stream ? NULL : victim;
}

static struct serve_slot applicant(const struct netaddr *funnel_client)
{
    struct serve_slot want = {.funnel = funnel_client != NULL};
    if (funnel_client)
        want.source = funnel_source(funnel_client);
    return want;
}
int serve_stream_admit(const struct netaddr *funnel_client)
{
    struct serve_slot want = applicant(funnel_client);
    return admit(&want) ? 0 : -1;
}
int serve_stream_open(struct serve_stream *s, uint16_t port, const char *service,
                      const struct netaddr *funnel_client)
{
    struct serve_slot want = applicant(funnel_client);
    struct serve_slot *slot = admit(&want);
    if (!slot)
        return -1;
    want.stream = s;
    want.opened = ++serve_slots_opened;
    *slot = want;
    memset(s->relay.side, 0, sizeof s->relay.side);
    for (unsigned i = 0; i < 2; i++)
        s->relay.buffer[i].used = s->relay.buffer[i].sent = 0;
    const size_t after_buffers = offsetof(struct serve_stream, relay.done);
    memset((char *)s + after_buffers, 0, sizeof *s - after_buffers);
    s->active = 1;
    s->port = port;
    fmt_copy(s->service, sizeof s->service, service);
    return 0;
}
void serve_stream_close(struct serve_stream *s)
{
    resolve_cancel(s);
    loop_timer_stop(&s->timer);
    serve_close(s, SERVE_CLIENT);
    serve_close(s, SERVE_BACKEND);
    for (unsigned i = 0; s->active && i < SERVE_CONNS; i++)
        if (serve_slots[i].stream == s)
            serve_slots[i].stream = NULL;
    s->active = 0;
}
