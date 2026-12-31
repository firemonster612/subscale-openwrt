/* Resolve A/AAAA with RESOLVE_QUERIES fixed jobs, connected UDP and bounded DNS decoding. */
#define _GNU_SOURCE
#include "base/resolve.h"
#include "base/dnsmsg.h"
#include "base/fmt.h"
#include "base/hosts.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/random.h"
#include "base/resolv_conf.h"
#include "base/sock.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

enum {
    RETRY_MS = 5000,
    ROUNDS = 2
};
struct query {
    struct loop_fd io;
    struct loop_timer timer;
    resolve_cb cb;
    void *ctx;
    struct resolve_result result;
    struct resolv_conf config; /* as when the query started */
    char name[DNSMSG_NAME_MAX + 1];
    uint16_t id;
    unsigned type, attempt, server;
    unsigned candidate, search_count, base_len, bare_first;
    int error;
};
static struct query queries[RESOLVE_QUERIES];
void resolve_set_paths(const char *resolv_path, const char *hosts_path)
{
    resolv_conf_set_path(resolv_path);
    hosts_set_path(hosts_path);
}
/* One packet shared by dispatches; no callback runs until parsing is finished. */
static uint8_t packet[512];

int resolve_init(const char *resolv_path, const char *hosts_path)
{
    resolve_set_paths(resolv_path, hosts_path);
    (void)resolv_conf_current();
    return 0;
}
static void detach(struct query *q)
{
    loop_timer_stop(&q->timer);
    if (q->io.fd >= 0) {
        loop_del(&q->io);
        close(q->io.fd);
        q->io.fd = -1;
    }
}
static void finish(struct query *q, int error)
{
    detach(q);
    resolve_cb cb = q->cb;
    void *ctx = q->ctx;
    struct resolve_result result = q->result;
    q->cb = NULL;
    /* Release the slot before calling upward: callbacks may start new jobs. */
    cb(ctx, error, &result);
}
static void send_query(struct query *q, int error);
/* ndots selects whether the bare name precedes or follows the search list. */
static void next_candidate(struct query *q)
{
    for (; q->candidate <= q->search_count; q->candidate++) {
        unsigned i = q->candidate;
        unsigned bare_index = q->bare_first ? 0 : q->search_count;
        const char *suffix = i == bare_index ? "" : q->config.searches[i - q->bare_first];
        size_t len = strlen(suffix);
        if (q->base_len + !!len + len > DNSMSG_NAME_MAX)
            continue;
        q->name[q->base_len] = 0;
        if (len) {
            q->name[q->base_len] = '.';
            memcpy(q->name + q->base_len + 1, suffix, len + 1);
        }
        q->type = DNSMSG_TYPE_A;
        q->attempt = 0;
        send_query(q, 0);
        return;
    }
    finish(q, ENOENT);
}
/* A failed family must not discard the other family's usable addresses. */
static void family_done(struct query *q, int error)
{
    if (error) {
        if (q->type == DNSMSG_TYPE_A)
            q->result.n4 = 0;
        else
            q->result.n6 = 0;
    }
    if (q->type == DNSMSG_TYPE_A) {
        q->error = error ? error : ENOENT;
        q->result.error_server = q->config.servers[q->server];
        q->type = DNSMSG_TYPE_AAAA;
        q->attempt = 0;
        send_query(q, 0);
        return;
    }
    if (q->result.n4 || q->result.n6) {
        error = 0;
        q->result.error_server = (struct netaddr){0};
    } else if (!error || error == ENOENT)
        error = q->error;
    else
        q->result.error_server = q->config.servers[q->server];
    if ((error == ENOENT || error == EAGAIN || error == ETIMEDOUT) &&
        q->candidate < q->search_count) {
        q->candidate++;
        next_candidate(q);
        return;
    }
    finish(q, error);
}
static void timeout(struct loop_timer *t)
{
    struct query *q = container_of(t, struct query, timer);
    send_query(q, ETIMEDOUT);
}
static int start_attempt(struct query *q)
{
    detach(q);
    unsigned i = q->attempt % q->config.nservers;
    q->server = i;
    const struct netaddr *server = &q->config.servers[i];
    int fd = sock_udp_bind(server->family, 0);
    if (fd < 0)
        return errno;
    (void)sock_set_mark(fd, SOCK_BYPASS_MARK);
    union sockaddr_inet addr;
    socklen_t len = netaddr_sockaddr(server, &addr);
    if (server->family == AF_INET6)
        addr.v6.sin6_scope_id = q->config.scopes[i];
    if (connect(fd, &addr.sa, len) < 0) {
        int error = errno;
        close(fd);
        return error;
    }
    q->io.fd = fd;
    if (loop_add(&q->io) < 0)
        return errno;
    random_bytes(&q->id, sizeof q->id);
    size_t n = dnsmsg_query(packet, q->id, q->name, q->type);
    ssize_t sent = send(q->io.fd, packet, n, 0);
    if (sent < 0 && errno != EAGAIN)
        return errno;
    if (sent >= 0 && (size_t)sent != n)
        return EMSGSIZE;
    loop_timer_set(&q->timer, RETRY_MS);
    return 0;
}
static void send_query(struct query *q, int error)
{
    do {
        if (error && ++q->attempt == q->config.nservers * ROUNDS) {
            family_done(q, error);
            return;
        }
        error = start_attempt(q);
    } while (error);
}
static void ready(struct loop_fd *f, uint32_t events)
{
    (void)events;
    struct query *q = container_of(f, struct query, io);
    ssize_t n = recv(f->fd, packet, sizeof packet, MSG_TRUNC);
    if (n < 0) {
        if (errno != EAGAIN && errno != EINTR)
            timeout(&q->timer);
        return;
    }
    struct dnsmsg_question question = {q->id, q->type, q->name};
    int error = dnsmsg_answer(packet, (size_t)n, sizeof packet, &question, &q->result);
    if (error < 0)
        return;
    if (error == EAGAIN)
        send_query(q, error);
    else
        family_done(q, error);
}
void resolve_format_error(char *out, size_t cap, const char *name, int error,
                          const struct netaddr *server)
{
    const char *reason = "no such host";
    if (error == ETIMEDOUT)
        reason = "i/o timeout";
    else if (error == EAGAIN)
        reason = "server misbehaving";
    char address[NETADDR_PORT_TEXT_MAX] = "";
    if (server && server->family)
        netaddr_format_port(server, address, sizeof address);
    fmt(out, cap, "lookup %s%s%s: %s", name, *address ? " on " : "", address, reason);
}
void resolve_cancel(void *ctx)
{
    for (struct query *q = queries; q < queries + RESOLVE_QUERIES; q++)
        if (q->cb && q->ctx == ctx) {
            detach(q);
            q->cb = NULL;
        }
}
int resolve_start(const char *name, resolve_cb cb, void *ctx)
{
    struct resolve_result result = {0};
    struct netaddr a;
    if (!netaddr_parse(&a, name)) {
        resolve_result_add(&result, &a);
        cb(ctx, 0, &result);
        return 0;
    }
    size_t len = strlen(name);
    if (len && name[len - 1] == '.')
        len--;
    if (!len || len > DNSMSG_NAME_MAX) {
        errno = EINVAL;
        return -1;
    }
    unsigned label = 0;
    for (size_t i = 0; i <= len; i++) {
        if (i == len || name[i] == '.') {
            if (!label || label > 63) {
                errno = EINVAL;
                return -1;
            }
            label = 0;
        } else
            label++;
    }
    hosts_lookup(name, &result);
    if (result.n4 || result.n6) {
        cb(ctx, 0, &result);
        return 0;
    }
    if (hosts_only()) {
        cb(ctx, ENOENT, &result);
        return 0;
    }
    const struct resolv_conf *config = resolv_conf_current();
    struct query *q;
    for (q = queries; q < queries + RESOLVE_QUERIES && q->cb; q++) {
    }
    if (q == queries + RESOLVE_QUERIES) {
        errno = EBUSY;
        return -1;
    }
    memset(q, 0, sizeof *q);
    q->io = (struct loop_fd){.fd = -1, .events = EPOLLIN, .cb = ready};
    q->config = *config;
    q->timer.cb = timeout;
    q->cb = cb;
    q->ctx = ctx;
    q->type = DNSMSG_TYPE_A;
    memcpy(q->name, name, len);
    q->name[len] = 0;
    q->base_len = (unsigned)len;
    q->search_count = name[len] == '.' ? 0 : config->nsearch;
    unsigned dots = 0;
    for (size_t i = 0; i < len; i++)
        dots += name[i] == '.';
    q->bare_first = dots >= config->ndots;
    next_candidate(q);
    return 0;
}
