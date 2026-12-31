/* Interactive driver for router_set and a real kernel/TUN UDP round trip. */
#define _GNU_SOURCE
#include "../support/memory.h"
#include "base/bytes.h"
#include "base/fmt.h"
#include "base/netaddr.h"
#include "base/netlink.h"
#include "health/health.h"
#include "health/health_ids.h"
#include "os/router.h"
#include "os/tun.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static struct netprefix addrs[ROUTER_MAX_ADDRS], routes[ROUTER_MAX_ROUTES],
    locals[ROUTER_MAX_LOCAL_ROUTES];

static bool deny_route_add;

ssize_t sendto(int fd, const void *data, size_t len, int flags, const struct sockaddr *addr,
               socklen_t addrlen)
{
    const struct nlmsghdr *msg = data;
    if (deny_route_add && len >= sizeof *msg && msg->nlmsg_type == RTM_NEWROUTE) {
        deny_route_add = false;
        errno = EPERM;
        return -1;
    }
    return syscall(SYS_sendto, fd, data, len, flags, addr, addrlen);
}

static bool has_route_warning(void)
{
    return health_visible() & HEALTH_BIT(ROUTER) &&
        !strcmp(health_arg(HEALTH_ROUTER), "operation not permitted");
}

static int route_health(void)
{
    const struct netprefix p = {.family = AF_INET, .bits = 32, .ip = {192, 0, 2, 1}};
    const struct router_config cfg = {.routes = &p, .route_count = 1};
    deny_route_add = true;
    if (router_set(&cfg) != EPERM || !has_route_warning())
        return EPROTO;
    if (router_set(&cfg) || has_route_warning())
        return EPROTO;
    return router_set(NULL);
}

static int prefix(struct netprefix *p)
{
    char text[64], *slash;
    unsigned bits;
    int used = 0;
    if (scanf("%63s", text) != 1 || !(slash = strchr(text, '/')) ||
        sscanf(slash + 1, "%u%n", &bits, &used) != 1 || slash[1 + used])
        return -1;
    *slash = 0;
    struct netaddr a;
    if (netaddr_parse(&a, text) || bits > netaddr_bit_len(a.family))
        return -1;
    p->family = a.family;
    p->bits = (uint8_t)bits;
    memcpy(p->ip, a.ip, 16);
    return 0;
}

static int packet_check(int tun)
{
    if (!(fcntl(tun, F_GETFD) & FD_CLOEXEC) || !(fcntl(tun, F_GETFL) & O_NONBLOCK))
        return -1;
    uint8_t packet[TUN_MTU];
    errno = 0;
    if (tun_read(packet, TUN_MTU - 1) != -1 || errno != EMSGSIZE)
        return -1;
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    struct sockaddr_in local = {.sin_family = AF_INET},
                       peer = {.sin_family = AF_INET, .sin_port = htons(12345)};
    inet_pton(AF_INET, "100.64.0.1", &local.sin_addr);
    inet_pton(AF_INET, "100.64.0.2", &peer.sin_addr);
    int result = -1;
    if (bind(fd, (void *)&local, sizeof local))
        goto out;
    uint8_t payload[TUN_MTU - 28];
    for (size_t i = 0; i < sizeof payload; i++)
        payload[i] = (uint8_t)i;
    if (sendto(fd, payload, sizeof payload, 0, (void *)&peer, sizeof peer) !=
        (ssize_t)sizeof payload)
        goto out;
    ssize_t n = 0;
    for (unsigned i = 0; i < 16; i++) {
        struct pollfd p = {.fd = tun, .events = POLLIN};
        if (poll(&p, 1, 2000) != 1)
            goto out;
        n = tun_read(packet, sizeof packet);
        if (n == TUN_MTU && packet[0] == 0x45 && packet[9] == 17 && be16(packet + 22) == 12345)
            break;
    }
    if (n != TUN_MTU || memcmp(packet + 28, payload, sizeof payload))
        goto out;
    uint8_t ip[4], port[2];
    memcpy(ip, packet + 12, 4);
    memcpy(packet + 12, packet + 16, 4);
    memcpy(packet + 16, ip, 4);
    memcpy(port, packet + 20, 2);
    memcpy(packet + 20, packet + 22, 2);
    memcpy(packet + 22, port, 2);
    packet[10] = packet[11] = packet[26] = packet[27] = 0;
    unsigned sum = 0;
    for (size_t i = 0; i < 20; i += 2)
        sum += be16(packet + i);
    while (sum >> 16)
        sum = (sum & 65535) + (sum >> 16);
    put_be16(packet + 10, (uint16_t)~sum);
    if (tun_write(packet, TUN_MTU) != TUN_MTU)
        goto out;
    struct pollfd p = {.fd = fd, .events = POLLIN};
    if (poll(&p, 1, 2000) != 1 || recv(fd, packet, sizeof packet, 0) != (ssize_t)sizeof payload ||
        memcmp(packet, payload, sizeof payload))
        goto out;
    result = 0;
out:
    close(fd);
    return result;
}

static int rss(void)
{
    return test_memory_report();
}

static int local_addresses(void)
{
    struct netaddr addresses[NETLINK_LOCAL_MAX];
    size_t count;
    int err = netlink_local_addresses(addresses, NETLINK_LOCAL_MAX, &count);
    if (err) {
        fd_printf(2, "local address dump: %s\n", strerror(err));
        return 1;
    }
    for (size_t i = 0; i < count; i++) {
        char text[NETADDR_TEXT_MAX];
        netaddr_format(addresses + i, text, sizeof text);
        fd_printf(1, "%s\n", text);
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "-local-addresses"))
        return local_addresses();
    int tun = tun_open(NULL);
    if (tun < 0 || router_init(NULL))
        return 1;
    fd_printf(2, "netprefix=%zu router_config=%zu\n", sizeof(struct netprefix),
              sizeof(struct router_config));
    fd_printf(1, "READY\n");
    char command[8];
    int result = 0;
    while (scanf("%7s", command) == 1) {
        int err;
        if (!strcmp(command, "Q"))
            break;
        if (!strcmp(command, "C"))
            err = router_close();
        else if (!strcmp(command, "N"))
            err = router_set(NULL);
        else if (!strcmp(command, "H"))
            err = route_health();
        else if (!strcmp(command, "D")) {
            char text[64];
            unsigned want;
            struct netaddr a;
            if (scanf("%63s %u", text, &want) != 2 || netaddr_parse(&a, text) ||
                router_uses_tun(&a) != (int)want)
                return 2;
            err = 0;
        } else if (!strcmp(command, "P")) {
            if (packet_check(tun)) {
                result = 1;
                break;
            }
            err = 0;
        } else if (!strcmp(command, "S")) {
            struct router_config cfg = {
                .local_addrs = addrs, .routes = routes, .local_routes = locals};
            unsigned snat, stateful;
            if (scanf("%zu %zu %zu %u %u", &cfg.local_addr_count, &cfg.route_count,
                      &cfg.local_route_count, &snat, &stateful) != 5 ||
                cfg.local_addr_count > ROUTER_MAX_ADDRS || cfg.route_count > ROUTER_MAX_ROUTES ||
                cfg.local_route_count > ROUTER_MAX_LOCAL_ROUTES) {
                result = 1;
                break;
            }
            cfg.firewall.snat_subnet_routes = snat != 0;
            cfg.firewall.stateful_filtering = stateful != 0;
            for (size_t i = 0; i < cfg.local_addr_count; i++)
                if (prefix(addrs + i))
                    return 2;
            for (size_t i = 0; i < cfg.route_count; i++)
                if (prefix(routes + i))
                    return 2;
            for (size_t i = 0; i < cfg.local_route_count; i++)
                if (prefix(locals + i))
                    return 2;
            err = router_set(&cfg);
        } else {
            result = 1;
            break;
        }
        fd_printf(1, "%s\n", err ? "ERR" : "OK");
    }
    router_close();
    close(tun);
    return rss() || result;
}
