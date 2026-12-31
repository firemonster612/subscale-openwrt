/* magicsock's UDP sockets, IPv4 and IPv6: the daemon's, bound with the transport's socket
 * options and port fallbacks, or the standalone netcheck's at the caller's address.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/feature.h"
#include "base/flag_env.h"
#include "base/go_errno.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/sock.h"
#include "health/health.h"
#include "health/health_ids.h"
#include "magic/magic_internal.h"
#include "magic/magic_net_internal.h"
#include "magic/magic_path.h"
#include "magic/magicsock.h"
#include "magic/netcheck.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "wg/wg_bulk.h"
#include <errno.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#ifdef __GLIBC__
#include <asm-generic/socket.h>
#endif
#include <unistd.h>

static struct loop_fd udp[NETADDR_SLOTS] = {{.fd = -1}, {.fd = -1}};
static uint16_t port[NETADDR_SLOTS]; /* bound ports, zero when unbound */
static uint16_t fixed_port;          /* --port; nonzero means fixed */
static int pmtu_env = -1;
static bool pmtu_requested, pmtu_enabled;

static const struct loop_fd *lent; /* the socket the bulk pipeline reads, or NULL */

#if WG_CRYPTO_WORKERS
struct loop_fd *magic_pipe_watch(const struct netaddr *addr)
{
    return &udp[netaddr_slot(addr->family)];
}
int magic_pipe_lend(struct loop_fd *socket)
{
    if (loop_mod(socket, 0))
        return -1;
    lent = socket;
    return 0;
}
void magic_pipe_give_back(struct loop_fd *socket)
{
    if (loop_mod(socket, EPOLLIN))
        abort();
    lent = NULL;
}
#endif
int magic_socket_lent(const struct loop_fd *f)
{
    return f == lent;
}
int magic_socket_fd(enum netaddr_slot slot)
{
    return udp[slot].fd;
}
uint16_t magic_socket_port(enum netaddr_slot slot)
{
    return port[slot];
}
void magic_ports(uint16_t ports[NETADDR_SLOTS])
{
    ports[NETADDR_V4] = port[NETADDR_V4];
    ports[NETADDR_V6] = port[NETADDR_V6];
}
/* Watch fd, bound to bound_port, as the family's socket; on failure close it, keeping errno. */
static int adopt(enum netaddr_slot slot, int fd, uint16_t bound_port)
{
    struct loop_fd *io = udp + slot;
    *io = (struct loop_fd){.fd = fd, .events = EPOLLIN, .cb = magic_udp_ready};
    if (!loop_add(io)) {
        if (UTS_HAS_CLIENTMETRICS) {
            int enabled = 1;
            if (!setsockopt(fd, SOL_SOCKET, SO_RXQ_OVFL, &enabled, sizeof enabled))
                metrics_udp_rxq_enabled();
            magic_udp_rx_reset(slot);
        }
        port[slot] = bound_port;
        return 0;
    }
    int error = errno;
    close(fd);
    io->fd = -1;
    errno = error;
    return -1;
}
static int bind_family(enum netaddr_slot slot, uint16_t requested)
{
    if (!MAGIC_UDP_ENABLED)
        return 0;
    struct loop_fd *io = udp + slot;
    magic_assert_idle();
    uint16_t ports[] = {requested ? requested : port[slot], port[slot], 0};
    loop_close(io);
    port[slot] = 0;
    for (size_t i = 0; i < 3; i++) {
        if (i && ports[i] == ports[i - 1])
            continue;
#if defined(__mips__) || __GNUC__ == 13
        /* GCC 13 LTO can miss the store through bound on sock_udp_open's success path. */
        uint16_t bound = 0;
#else
        uint16_t bound;
#endif
        int fd = sock_udp_open(netaddr_slot_family(slot), ports[i], &bound);
        if (fd < 0)
            continue;
        if (!adopt(slot, fd, bound)) {
            magic_udp_offload(slot);
            if (slot == NETADDR_V4)
                health_clear(HEALTH_UDP_BIND);
            return 0;
        }
    }
    if (slot == NETADDR_V4) {
        int error = errno;
        health_set(HEALTH_UDP_BIND, NULL);
        errno = error;
    }
    return -1;
}
/* peermtu_linux.go: a missing family is OK, but every open socket must agree. */
static bool set_pmtu(bool enable)
{
    int mode = enable ? IP_PMTUDISC_DO : IP_PMTUDISC_DONT;
    bool any = false, failed = false;
    for (enum netaddr_slot slot = NETADDR_V4; slot < NETADDR_SLOTS; slot++) {
        int fd = udp[slot].fd;
        if (fd < 0)
            continue;
        int level = slot == NETADDR_V4 ? IPPROTO_IP : IPPROTO_IPV6;
        int option = slot == NETADDR_V4 ? IP_MTU_DISCOVER : IPV6_MTU_DISCOVER;
        if (setsockopt(fd, level, option, &mode, sizeof mode)) {
            log_printf("magicsock: peermtu: setting UDP IPv%d discovery mode: %s",
                       slot == NETADDR_V4 ? 4 : 6, go_errno_text(errno));
            failed = true;
        }
        any = true;
    }
    return any && !failed;
}
static bool update_pmtu(void)
{
    if (pmtu_requested == pmtu_enabled)
        return false;
    bool applied = set_pmtu(pmtu_requested);
    if (!applied)
        (void)set_pmtu(false);
    pmtu_enabled = applied && pmtu_requested;
    return true;
}
void magic_socket_pmtu_config(const struct netmap *nm)
{
    if (!MAGIC_UDP_ENABLED)
        return;
    const struct nm_node *self = nm ? netmap_self(nm) : NULL;
    pmtu_requested = pmtu_env >= 0 ? pmtu_env : netmap_node_has_cap(nm, self, "peer-mtu-enable");
    if (!update_pmtu())
        return;
    for (struct path *p = NULL; (p = magic_path_next(p));)
        magic_path_rebound(p);
}
bool magic_socket_pmtu_enabled(void)
{
    return pmtu_enabled;
}
int magic_socket_open(uint16_t fixed)
{
    fixed_port = fixed;
    for (enum netaddr_slot slot = NETADDR_V4; slot < NETADDR_SLOTS; slot++)
        if (bind_family(slot, fixed)) {
            if (slot == NETADDR_V4)
                return -1;
            log_printf("magicsock: IPv6 UDP unavailable: %s", go_errno_text(errno));
        }
    if (MAGIC_UDP_ENABLED) {
        pmtu_env = flag_env_opt_bool("TS_DEBUG_ENABLE_PMTUD");
        magic_socket_pmtu_config(NULL);
    }
    return 0;
}
void magic_socket_rebind(void)
{
    for (enum netaddr_slot slot = NETADDR_V4; slot < NETADDR_SLOTS; slot++)
        if (bind_family(slot, fixed_port))
            log_printf("magicsock: rebind: %s", go_errno_text(errno));
    if (udp[NETADDR_V4].fd >= 0)
        (void)update_pmtu();
}
uint16_t magic_socket_fixed_port(void)
{
    return fixed_port;
}
int magic_check_bind(const struct netaddr *addr, uint32_t scope)
{
    enum netaddr_slot slot = netaddr_slot(addr->family);
    int fd = socket(addr->family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    (void)sock_set_mark(fd, SOCK_BYPASS_MARK);
    union sockaddr_inet sa;
    socklen_t len = netaddr_sockaddr(addr, &sa);
    if (slot == NETADDR_V6) {
        int one = 1;
        (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);
        sa.v6.sin6_scope_id = scope;
    }
    if (bind(fd, &sa.sa, len)) {
        int error = errno;
        close(fd);
        errno = error;
        return -1;
    }
    len = sizeof sa;
    uint16_t bound = getsockname(fd, &sa.sa, &len) ? 0 : netaddr_from_sockaddr(&sa).port;
    return adopt(slot, fd, bound);
}
void magic_socket_close_all(void)
{
    magic_assert_idle();
    for (enum netaddr_slot slot = NETADDR_V4; slot < NETADDR_SLOTS; slot++)
        loop_close(&udp[slot]);
    pmtu_requested = pmtu_enabled = false;
    health_clear(HEALTH_UDP_BIND);
}
