/* Dial a served stream's resolved backend addresses in turn. */
#include "base/netaddr.h"
#include "base/resolve.h"
#include "conn/conn.h"
#include "serve/serve_internal.h"

int serve_stream_dial(struct serve_stream *s)
{
    const struct resolve_result *r = &s->backend;
    unsigned count = s->prefer_ipv6 ? r->n6 : r->n4;
    const struct netaddr *first = s->prefer_ipv6 ? r->v6 : r->v4;
    const struct netaddr *second = s->prefer_ipv6 ? r->v4 : r->v6;
    while (s->next < r->n4 + r->n6) {
        unsigned i = s->next++;
        struct netaddr dst = i < count ? first[i] : second[i - count];
        dst.port = s->backend_port;
        if (!conn_dial_bypass(&s->relay.side[SERVE_BACKEND], &dst))
            return 0;
    }
    return -1;
}
int serve_stream_resolved(struct serve_stream *s, int error, const struct resolve_result *result)
{
    if (error)
        return -1;
    s->backend = *result;
    s->next = 0;
    return serve_stream_dial(s);
}
