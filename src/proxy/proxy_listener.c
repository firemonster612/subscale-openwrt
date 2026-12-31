/* Bind the requested kernel proxy listeners, sharing one for SOCKS5 and HTTP. */
#define _GNU_SOURCE
#include "base/go_errno.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/parse.h"
#include "base/resolve.h"
#include "base/sock.h"
#include "outproxy/outproxy.h"
#include "proxy/proxy.h"
#include "proxy/proxy_internal.h"
#include "proxy/socks5.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#ifdef __GLIBC__
#include <asm-generic/socket.h>
#endif

/* The config proxy_start last took, with empty credentials for NULL ones. */
static struct proxy_config proxy_config;
const struct proxy_config *proxy_current_config(void)
{
    return &proxy_config;
}
static struct proxy_listener {
    struct loop_fd io;
    struct socks5_addr bind;
    enum proxy_protocol protocol;
    uint8_t active;
} proxy_listeners[2];
static int proxy_startup_error;

int proxy_failed(void)
{
    return proxy_startup_error;
}
static void failed(void)
{
    proxy_startup_error = 1;
    log_printf("proxy listener: %s", go_errno_text(errno));
    loop_stop();
}
static void accept_ready(struct loop_fd *io, uint32_t events)
{
    (void)events;
    struct proxy_listener *l = container_of(io, struct proxy_listener, io);
    for (unsigned batch = 0; batch < PROXY_CONNECTIONS; batch++) {
        union sockaddr_inet sa;
        int fd = sock_tcp_accept(io->fd, &sa);
        if (fd < 0)
            return;
        struct netaddr peer = netaddr_from_sockaddr(&sa);
        netaddr_unmap(&peer);
        proxy_accept(fd, l->protocol, &peer);
    }
}
static void resolved(void *ctx, int error, const struct resolve_result *r)
{
    struct proxy_listener *l = ctx;
    if (error || (!r->n4 && !r->n6)) {
        errno = error ? error : EADDRNOTAVAIL;
        failed();
        return;
    }
    struct netaddr ip = r->n4 ? r->v4[0] : r->v6[0];
    ip.port = l->bind.port;
    union sockaddr_inet sa;
    socklen_t len = netaddr_sockaddr(&ip, &sa);
    int fd = socket(ip.family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    int one = 1;
    if (fd < 0 || setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) ||
        bind(fd, &sa.sa, len) || listen(fd, PROXY_CONNECTIONS) || getsockname(fd, &sa.sa, &len)) {
        int saved = errno;
        if (fd >= 0)
            close(fd);
        errno = saved;
        failed();
        return;
    }
    l->io = (struct loop_fd){.fd = fd, .events = EPOLLIN, .cb = accept_ready};
    if (loop_add(&l->io)) {
        close(fd);
        failed();
        return;
    }
    l->active = 1;
    ip = netaddr_from_sockaddr(&sa);
    outproxy_set_self(&ip);
    if (!l->bind.port) {
        char text[NETADDR_PORT_TEXT_MAX];
        netaddr_format_port(&ip, text, sizeof text);
        log_printf("%s listening on %s", l->protocol == PROXY_SOCKS ? "SOCKS5" : "HTTP proxy",
                   text);
    }
}
static int start_listener(struct proxy_listener *l, const char *address,
                          enum proxy_protocol protocol)
{
    const char *port = strrchr(address, ':');
    size_t n = port ? (size_t)(port - address) : 0;
    uint64_t number;
    if (!port || parse_u64(port + 1, strlen(port + 1), 10, &number) || number > 65535 || n > 255) {
        errno = EINVAL;
        return -1;
    }
    if (*address == '[' && n > 1 && address[n - 1] == ']') {
        address++;
        n -= 2;
    } else if (memchr(address, ':', n)) {
        errno = EINVAL;
        return -1;
    }
    memcpy(l->bind.host, address, n);
    l->bind.host[n] = 0;
    l->bind.port = (uint16_t)number;
    l->protocol = protocol;
    if (!n) {
        struct resolve_result r = {.n6 = 1, .v6 = {{.family = AF_INET6}}};
        resolved(l, 0, &r);
        return proxy_startup_error ? -1 : 0;
    }
    return resolve_start(l->bind.host, resolved, l);
}
int proxy_start(const struct proxy_config *config)
{
    proxy_startup_error = 0;
    proxy_config = *config;
    if (!proxy_config.username)
        proxy_config.username = "";
    if (!proxy_config.password)
        proxy_config.password = "";
    const char *socks = config->socks_address, *http = config->http_address;
    enum proxy_protocol mode = PROXY_SOCKS;
    const char *port = strrchr(socks, ':');
    if (*socks && port && !strcmp(socks, http) && strcmp(port, ":0") != 0) {
        mode = PROXY_MUX;
        http = "";
    }
    if ((*socks && start_listener(&proxy_listeners[0], socks, mode)) ||
        (*http && start_listener(&proxy_listeners[1], http, PROXY_HTTP)))
        return -1;
    return proxy_startup_error ? -1 : 0;
}
void proxy_close(void)
{
    proxy_connections_close();
    for (unsigned i = 0; i < 2; i++) {
        struct proxy_listener *l = &proxy_listeners[i];
        resolve_cancel(l);
        if (l->active) {
            loop_del(&l->io);
            close(l->io.fd);
        }
        memset(l, 0, sizeof *l);
    }
}
