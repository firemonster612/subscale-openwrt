/* Reconcile filtered TCPForward listeners on self's Tailscale addresses. */
#include "serve/serve.h"
#include "base/fmt.h"
#include "base/netaddr.h"
#include "base/parse.h"
#include "conn/conn.h"
#include "metrics/metrics_serve.h"
#include "netmap/netmap.h"
#include "serve/serve_internal.h"
#include "serve/serve_tls.h"
#include "serveconfig/serve_config.h"
#include "tailcfg/tailcfg.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* What a served port does with a connection, as tcpHandlerForServe decides it: HTTPS and
 * HTTP win over TCPForward, and a port with none of them does not listen. */
enum serve_port_kind {
    SERVE_PORT_NONE,
    SERVE_PORT_TCP,
    SERVE_PORT_HTTP,
    SERVE_PORT_HTTPS
};
static struct serve_port {
    struct conn_listener listeners[TAILCFG_MAX_LOCAL_ADDRS];
    struct serve_view handler;
    enum serve_port_kind kind;
    uint16_t port;
    uint8_t wanted;
} serve_ports[SERVE_TCP_MAX];
/* Listener pointers stay put while registered. Reuse holes, then extend the table. */
static unsigned serve_ports_end;
_Static_assert(SERVE_TCP_MAX *TAILCFG_MAX_LOCAL_ADDRS <= CONN_LISTENERS_SERVE,
               "conn has a listener for every serve port on every self address");
/* What serve_apply last applied; every Serve module reads it through serve_current. */
static struct {
    const struct netmap *map;
    struct serve_view config;
} serve_applied;

const struct netmap *serve_current(struct serve_view *config)
{
    *config = serve_applied.config;
    return serve_applied.map;
}

int serve_stream_retired(const struct serve_stream *s, uint16_t port)
{
    return !conn_userspace() && s->active && !s->service[0] && s->port == port &&
        conn_intercepted(&s->relay.side[SERVE_CLIENT]);
}

static struct serve_port *find_port(uint16_t port)
{
    for (unsigned i = 0; i < serve_ports_end; i++)
        if (port && serve_ports[i].port == port)
            return &serve_ports[i];
    return NULL;
}
static enum serve_port_kind port_kind(struct serve_view h);

struct conn *serve_dispatch(struct conn_listener *l, const struct netaddr *peer, unsigned flags,
                            struct serve_view handler, const char *service)
{
    switch (port_kind(handler)) {
    case SERVE_PORT_HTTPS:
        return serve_http_accept(l, peer, flags | SERVE_ACCEPT_TLS, service);
    case SERVE_PORT_HTTP:
        return serve_http_accept(l, peer, flags, service);
    case SERVE_PORT_TCP:
        return serve_tcp_accept(l, peer, flags, handler, service);
    default:
        return NULL;
    }
}
static struct conn *dispatch(struct conn_listener *l, const struct netaddr *peer, unsigned flags)
{
    struct serve_port *p = find_port(l->addr.port);
    return p ? serve_dispatch(l, peer, flags, p->handler, "") : NULL;
}
static struct conn *accept_tcp(struct conn_listener *l, const struct netaddr *peer)
{
    return dispatch(l, peer, 0);
}
struct conn *serve_ingress(const char *target, const struct netaddr *src)
{
    const char *colon = strrchr(target, ':');
    uint64_t port;
    if (!serve_config_funnel(serve_applied.config, target) || !colon ||
        parse_u64(colon + 1, strlen(colon + 1), 10, &port) || port > UINT16_MAX)
        return NULL;
    struct serve_port *p = find_port((uint16_t)port);
    struct conn_listener *l = NULL;
    struct netaddr client = *src;
    netaddr_unmap(&client);
    /* A served port listens on each self address; the one in the client's family
     * is the PROXY header destination, as in forwardTCPWithProxyProtocol. */
    for (unsigned i = 0; p && i < TAILCFG_MAX_LOCAL_ADDRS; i++)
        if (conn_listening(&p->listeners[i]) &&
            (!l || p->listeners[i].addr.family == client.family))
            l = &p->listeners[i];
    return l ? dispatch(l, src, SERVE_ACCEPT_FUNNEL) : NULL;
}
/* The port whose listeners hold l. */
static const struct serve_port *listener_port(const struct conn_listener *l)
{
    size_t offset = (size_t)((const char *)l - (const char *)serve_ports);
    return &serve_ports[offset / sizeof serve_ports[0]];
}
static int bind_tcp(struct conn_listener *l)
{
    l->addr.port = listener_port(l)->port;
    l->accept = accept_tcp;
    l->mode = conn_userspace() ? CONN_LISTEN_NETSTACK : CONN_LISTEN_HOST_AND_NETSTACK;
    l->unfiltered = 0;
    return conn_listen(l);
}
static void listen_port(struct serve_port *p, const struct netmap *map)
{
    const struct conn_listener_set set = {p->listeners, TAILCFG_MAX_LOCAL_ADDRS, bind_tcp};
    (void)conn_listen_self(&set, map);
}
static enum serve_port_kind port_kind(struct serve_view h)
{
    if (serve_config_true(serve_config_member(h, SERVE_FIELD_HTTPS)))
        return SERVE_PORT_HTTPS;
    if (serve_config_true(serve_config_member(h, SERVE_FIELD_HTTP)))
        return SERVE_PORT_HTTP;
    char target[SERVE_STRING_MAX + 1];
    size_t len;
    return !serve_config_string(serve_config_member(h, SERVE_FIELD_TCP_FORWARD), target, &len) &&
            len
        ? SERVE_PORT_TCP
        : SERVE_PORT_NONE;
}
static void want_ports(struct serve_view config)
{
    size_t cursor = 0;
    char key[SERVE_KEY_MAX];
    struct serve_view h, tcp = serve_config_member(config, SERVE_FIELD_TCP);
    while ((h = serve_config_next(tcp, &cursor, key)).json) {
        uint64_t port;
        if (parse_u64(key, strlen(key), 10, &port) || !port || port > UINT16_MAX)
            continue;
        struct serve_port *free = NULL, *p = NULL;
        for (unsigned i = 0; i < serve_ports_end; i++) {
            if (serve_ports[i].port == port) {
                p = &serve_ports[i];
                break;
            }
            if (!free && !serve_ports[i].port)
                free = &serve_ports[i];
        }
        if (!p) {
            if (!free && serve_ports_end < SERVE_TCP_MAX)
                free = &serve_ports[serve_ports_end++];
            p = free;
        }
        if (!p || p->wanted)
            continue;
        p->port = (uint16_t)port;
        p->handler = h;
        p->kind = port_kind(h);
        p->wanted = 1;
    }
}
static int serve_service_configured(const char *name)
{
    struct serve_view services = serve_config_member(serve_applied.config, SERVE_FIELD_SERVICES);
    struct serve_view service = serve_config_member(services, name);
    return service.json && *service.json != 'n';
}
void serve_apply(const struct netmap *map, struct serve_view config)
{
    serve_applied.map = map;
    serve_applied.config = map ? config : (struct serve_view){0};
    metrics_serve_retain(serve_service_configured);
    serve_tls_refresh();
    if (!map)
        serve_http_close_all();
    for (unsigned i = 0; i < serve_ports_end; i++) {
        struct serve_port *p = &serve_ports[i];
        if (!p->port)
            continue;
        char key[6];
        fmt(key, sizeof key, "%u", p->port);
        if (!map || !serve_config_tcp(config, key).json) {
            listen_port(p, NULL);
            serve_tcp_retire(p->port);
            serve_http_retire(p->port);
            p->port = 0;
        }
        p->wanted = 0;
    }
    size_t cursor = 0;
    struct serve_view fg = serve_config_member(config, SERVE_FIELD_FOREGROUND), child;
    while (map && (child = serve_config_next(fg, &cursor, NULL)).json)
        want_ports(child);
    if (map)
        want_ports(config);
    for (unsigned i = 0; i < serve_ports_end; i++) {
        struct serve_port *p = &serve_ports[i];
        if (!p->port)
            continue;
        listen_port(p, p->wanted && p->kind != SERVE_PORT_NONE ? map : NULL);
        if (!p->wanted)
            p->port = 0;
    }
    while (serve_ports_end && !serve_ports[serve_ports_end - 1].port)
        serve_ports_end--;
    if (!map)
        serve_tcp_close_all();
}
