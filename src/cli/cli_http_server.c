/* Listen on a Go-style TCP address and give each CLI HTTP connection its own process. */
/* Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "cli/cli_http_server.h"
#include "base/go_errno.h"
#include "base/loop.h"
#include "base/loop_child.h"
#include "base/netaddr.h"
#include "base/parse.h"
#include "base/sock.h"
#include "cli/cli.h"
#include "cli/cli_target.h"
#include <errno.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#ifdef __GLIBC__
#include <asm-generic/socket.h>
#include <linux/prctl.h>
#endif
#include <sys/prctl.h>
#include <sys/types.h>
#include <unistd.h>

enum {
    WEB_CHILDREN = 32
};

static int listen_failure(const char *address, const char *err)
{
    return cli_fail("listen tcp: address %s: %s", address, err);
}

static int parse_listen(const char *address, char host[256], const char **port)
{
    const char *start = address + (*address == '['), *end = strrchr(start, ':');
    if (!*address) {
        host[0] = 0;
        *port = "0";
        return 0;
    }
    if (!end)
        return listen_failure(address, "missing port in address");
    if (start != address) {
        if (end == start || end[-1] != ']')
            return listen_failure(address, "missing ']' in address");
        end--;
    } else if (memchr(start, ':', (size_t)(end - start)))
        return listen_failure(address, "too many colons in address");
    size_t n = (size_t)(end - start);
    if (n >= 256)
        return listen_failure(address, "invalid host");
    memcpy(host, start, n);
    host[n] = 0;
    *port = end + (start != address ? 2 : 1);
    if (!**port)
        *port = "0";
    return 0;
}

static int listen_port(const char *port, uint16_t *out)
{
    uint64_t number;
    int plus = *port == '+';
    if (!parse_u64(port + plus, strlen(port) - (size_t)plus, 10, &number)) {
        if (number > UINT16_MAX)
            return cli_fail("listen tcp: address %s: invalid port", port);
        *out = (uint16_t)number;
        return 0;
    }
    if (*port == '-')
        return cli_fail("listen tcp: address %s: invalid port", port);
    const struct servent *service = getservbyname(port, "tcp");
    if (!service)
        return cli_fail("listen tcp: lookup tcp/%s: unknown port", port);
    *out = ntohs((uint16_t)service->s_port);
    return 0;
}

static int listen_socket(const char *host, struct netaddr *ip)
{
    int wildcard = netaddr_is_unspecified(ip);
    int ipv4_wildcard = wildcard && (ip->family == AF_INET || !*host);
    if (wildcard)
        ip->family = AF_INET6;
    int fd = socket(ip->family, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0 && ipv4_wildcard && (errno == EAFNOSUPPORT || errno == EPROTONOSUPPORT)) {
        ip->family = AF_INET;
        fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    }
    return fd;
}

int cli_http_listen(const char *address)
{
    char host[256] = "";
    const char *port = "0";
    if (parse_listen(address, host, &port))
        return -1;
    struct netaddr ip = {.family = AF_INET6};
    const char *zone = NULL;
    if (*host && netaddr_parse_zone(&ip, host, &zone) && cli_resolve_host(host, &ip)) {
        cli_fail("listen tcp: lookup %s: no such host", host);
        return -1;
    }
    if (listen_port(port, &ip.port))
        return -1;
    int fd = listen_socket(host, &ip);
    int error = errno;
    if (fd >= 0) {
        union sockaddr_inet addr;
        socklen_t size = netaddr_sockaddr(&ip, &addr);
        if (ip.family == AF_INET6) {
            int zero = 0;
            setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof zero);
            if (zone) {
                uint64_t number;
                addr.v6.sin6_scope_id =
                    parse_u64(zone, strlen(zone), 10, &number) || number > UINT32_MAX
                    ? if_nametoindex(zone)
                    : (uint32_t)number;
            }
        }
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        if (!bind(fd, &addr.sa, size) && !listen(fd, SOMAXCONN))
            return fd;
        error = errno;
        close(fd);
    }
    cli_fail("listen tcp %s: bind: %s", address, go_errno_text(error));
    return -1;
}

struct web_server;
struct web_client {
    struct loop_child child;
    struct web_server *server;
};
struct web_server {
    struct loop_fd listener;
    struct web_client clients[WEB_CHILDREN];
    cli_http_handler *serve;
    void *ctx;
    unsigned active;
    int error;
};

static void listener_error(struct web_server *web)
{
    web->error = errno;
    loop_stop();
}

static void client_done(struct loop_fd *ready, uint32_t events)
{
    (void)events;
    struct web_client *client = container_of(ready, struct web_client, child.readiness);
    struct web_server *web = client->server;
    loop_child_reap_watch(&client->child, NULL);
    if (web->active-- == WEB_CHILDREN && loop_add(&web->listener))
        listener_error(web);
}

static void accept_web(struct loop_fd *listener, uint32_t events)
{
    (void)events;
    struct web_server *web = container_of(listener, struct web_server, listener);
    int fd = accept4(listener->fd, NULL, NULL, SOCK_CLOEXEC);
    if (fd < 0) {
        if (errno != EAGAIN && errno != EINTR && errno != ECONNABORTED)
            listener_error(web);
        return;
    }
    /* Each child owns the CLI and LocalAPI scratch buffers for this connection. */
    pid_t parent = getpid();
    pid_t child = fork();
    if (!child) {
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent)
            _exit(1);
        close(listener->fd);
        web->serve(fd, web->ctx);
        _exit(0);
    }
    close(fd);
    if (child < 0)
        return;
    struct web_client *client = web->clients;
    while (loop_child_pid(&client->child))
        client++;
    client->server = web;
    loop_child_watch(&client->child, child, client_done);
    if (++web->active == WEB_CHILDREN)
        loop_del(listener);
}

int cli_http_serve(int listener, cli_http_handler *serve, void *ctx)
{
    struct web_server web = {
        .listener = {.fd = listener, .events = EPOLLIN, .cb = accept_web},
        .serve = serve,
        .ctx = ctx,
    };
    if (loop_add(&web.listener) || loop_run())
        web.error = errno;
    loop_close(&web.listener);
    for (size_t i = 0; i < WEB_CHILDREN; i++)
        loop_child_cancel(&web.clients[i].child);
    return web.error;
}
