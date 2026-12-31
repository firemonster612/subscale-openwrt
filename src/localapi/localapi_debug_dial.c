/* Compare system, user, peer and bare dials without blocking the daemon. */
#define _GNU_SOURCE
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/lit.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/parse.h"
#include "base/sock.h"
#include "conn/conn.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

enum {
    DEBUG_DIAL_JOBS = 4,
    DEBUG_DIALERS = 4,
    DEBUG_DIAL_DEADLINE_MS = 5000
};
struct debug_dial;
struct debug_dialer {
    struct conn conn;
    struct debug_dial *job;
    unsigned index;
    uint8_t done;
};
struct debug_dial {
    struct localapi_req *request;
    struct loop_timer timer;
    struct debug_dialer dialer[DEBUG_DIALERS];
    struct netaddr addr;
    unsigned pending;
    size_t len;
    char network[16], output[2048];
};
static struct debug_dial localapi_debug_dials[DEBUG_DIAL_JOBS];
static const char *const dialer_names[] = {"SystemDial", "UserDial", "PeerDial", "BareDial"};

static void close_job(struct debug_dial *j)
{
    loop_timer_stop(&j->timer);
    for (unsigned i = 0; i < DEBUG_DIALERS; i++)
        conn_close(&j->dialer[i].conn);
    j->request = NULL;
}

static void cancel(void *request)
{
    for (unsigned i = 0; i < DEBUG_DIAL_JOBS; i++)
        if (localapi_debug_dials[i].request == request)
            close_job(&localapi_debug_dials[i]);
}

static void finish(struct debug_dial *j)
{
    if (j->pending)
        return;
    struct localapi_req *r = j->request;
    close_job(j);
    localapi_reply_bytes(r, 200, "text/plain; charset=utf-8", j->output, j->len);
}

static void result(struct debug_dialer *d, int error)
{
    if (d->done)
        return;
    d->done = 1;
    struct debug_dial *j = d->job;
    char message[256] = "<nil>", addr[NETADDR_PORT_TEXT_MAX];
    netaddr_format_port(&j->addr, addr, sizeof addr);
    if (error == EPROTONOSUPPORT)
        fmt(message, sizeof message, "dial %s: unknown network %s", j->network, j->network);
    else if (error == EAFNOSUPPORT)
        fmt(message, sizeof message, "dial %s: address %s: no suitable address found", j->network,
            addr);
    else if (error)
        fmt(message, sizeof message, "dial %s %s: %s%s", j->network, addr,
            error == ETIMEDOUT ? "" : "connect: ",
            error == ETIMEDOUT ? "i/o timeout" : go_errno_text(error));
    j->len += fmt(j->output + j->len, sizeof j->output - j->len, "[%s] connected=%s err=%s\n",
                  dialer_names[d->index], error ? "false" : "true", message);
    conn_close(&d->conn);
    j->pending--;
}

static void ready(struct conn *c, unsigned events)
{
    struct debug_dialer *d = container_of(c, struct debug_dialer, conn);
    int error = 0;
    if (events & CONN_HUP)
        error = c->err ? c->err : ECONNRESET;
    result(d, error);
    finish(d->job);
}

static void timeout(struct loop_timer *timer)
{
    struct debug_dial *j = container_of(timer, struct debug_dial, timer);
    for (unsigned i = 0; i < DEBUG_DIALERS; i++)
        result(&j->dialer[i], ETIMEDOUT);
    finish(j);
}

static int start_dial(struct debug_dialer *d)
{
    struct debug_dial *j = d->job;
    int udp = !strncmp(j->network, LIT("udp"));
    if (!udp) {
        if (d->index == 0)
            return conn_dial_bypass(&d->conn, &j->addr);
        if (d->index == 1)
            return conn_dial(&d->conn, &j->addr);
        return conn_dial_bare(&d->conn, &j->addr);
    }
    if (d->index == 1)
        return conn_dial_udp(&d->conn, &j->addr);
    return conn_dial_udp_kernel(&d->conn, &j->addr, 0, d->index == 0 ? SOCK_BYPASS_MARK : 0);
}

void localapi_serve_debug_dial_types(struct localapi_req *r)
{
    char ip[LOCALAPI_QUERY_MAX], port[LOCALAPI_QUERY_MAX], network[LOCALAPI_QUERY_MAX];
    (void)localapi_form_value(r, "ip", ip, sizeof ip);
    (void)localapi_form_value(r, "port", port, sizeof port);
    (void)localapi_form_value(r, "network", network, sizeof network);
    if (strchr(ip, ':') && *ip != '[') {
        char joined[520], quoted[640], error[1500];
        fmt(joined, sizeof joined, "%s:%s", ip, port);
        flag_quote(quoted, sizeof quoted, joined);
        size_t n = fmt(error, sizeof error,
                       "invalid address %s: invalid ip:port %s, IPv6 addresses must be surrounded "
                       "by square brackets",
                       quoted, quoted);
        localapi_reply_bytes(r, 400, "text/plain; charset=utf-8", error, n);
        return;
    }
    if (*ip == '[' && strlen(ip) > 2 && ip[strlen(ip) - 1] == ']') {
        size_t len = strlen(ip);
        memmove(ip, ip + 1, len - 2);
        ip[len - 2] = 0;
    }
    struct netaddr addr;
    uint64_t number;
    if (netaddr_parse(&addr, ip) || parse_u64(port, strlen(port), 10, &number) || number > 65535) {
        localapi_reply_error(r, 400, "invalid address");
        return;
    }
    addr.port = (uint16_t)number;
    struct debug_dial *j = NULL;
    for (unsigned i = 0; i < DEBUG_DIAL_JOBS; i++)
        if (!localapi_debug_dials[i].request) {
            j = &localapi_debug_dials[i];
            break;
        }
    if (!j) {
        localapi_reply_error(r, 503, "too many debug dial requests");
        return;
    }
    memset(j, 0, sizeof *j);
    j->request = r;
    j->addr = addr;
    j->pending = DEBUG_DIALERS;
    fmt_copy(j->network, sizeof j->network, network);
    localapi_defer(r, cancel);
    j->timer.cb = timeout;
    loop_timer_set(&j->timer, DEBUG_DIAL_DEADLINE_MS);
    for (unsigned i = 0; i < DEBUG_DIALERS; i++) {
        struct debug_dialer *d = &j->dialer[i];
        d->job = j;
        d->index = i;
        d->conn.ready = ready;
        if (strcmp(network, "tcp") != 0 && strcmp(network, "tcp4") != 0 &&
            strcmp(network, "tcp6") != 0 && strcmp(network, "udp") != 0 &&
            strcmp(network, "udp4") != 0 && strcmp(network, "udp6") != 0)
            result(d, EPROTONOSUPPORT);
        else if ((strchr(network, '4') && addr.family != AF_INET) ||
                 (strchr(network, '6') && addr.family != AF_INET6))
            result(d, EAFNOSUPPORT);
        else if (start_dial(d))
            result(d, errno);
    }
    finish(j);
}
