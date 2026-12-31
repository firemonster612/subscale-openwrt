/* Drive the normal port mapper to a UPnP lease against an in-process gateway: the kernel's
 * default route comes from a fake netlink reply, discovery and SSDP from a datagram pair, and
 * the IGD's description and SOAP replies from an HTTP server on loopback. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/clock.h"
#include "../support/listener.h"
#include "../support/loop_drive.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/sock.h"
#include "metrics/metrics.h"
#include "portmap/portmap.h"
#include <errno.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

enum {
    LOCAL_PORT = 41641,
    PXP = 5351,
    SSDP = 1900,
    SENT_MAX = 16
};

/* The default route's gateway and preferred source; the IGD answers on the gateway. */
static uint8_t gateway_ip[4] = {192, 168, 1, 1}, self_ip[4] = {192, 168, 1, 2};
static uint16_t http_port;  /* the loopback HTTP server that stands in for the IGD */
static int mapper = -1;     /* the mapper's UDP socket: one end of a datagram pair */
static int gateway = -1;    /* the pair's other end */
static int route_fd = -1;   /* the socket the mapper reads routes from */
static uint32_t route_seq;  /* the route dump waiting for its reply, 0 for none */
static uint16_t reply_port; /* the gateway port the next datagram seems to come from */
static struct {
    uint8_t ip[4];
    uint16_t port;
} sent[SENT_MAX];
static unsigned nsent;

/* The mapper's UDP socket, its datagrams carried to the test's gateway end. */
static int udp_pair(void)
{
    int pair[2];
    CHECK(!socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair));
    if (gateway >= 0)
        close(gateway);
    gateway = pair[1];
    mapper = pair[0];
    return pair[0];
}
/* A closed socket's number comes back for the next socket, which drops the old role. */
int socket(int family, int type, int protocol)
{
    int fd;
    if (family == AF_NETLINK)
        fd = route_fd = (int)syscall(SYS_socket, AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    else if (family != AF_INET || (type & 0xf) != SOCK_DGRAM)
        fd = (int)syscall(SYS_socket, family, type, protocol);
    else
        return udp_pair();
    if (fd == mapper)
        mapper = -1;
    return fd;
}
int bind(int fd, const struct sockaddr *addr, socklen_t len)
{
    if (addr->sa_family == AF_NETLINK || fd == mapper)
        return 0;
    return (int)syscall(SYS_bind, fd, addr, len);
}
/* The IGD's TCP connections go to the loopback server instead. */
int connect(int fd, const struct sockaddr *addr, socklen_t len)
{
    const struct sockaddr_in *to = (const void *)addr;
    if (addr->sa_family != AF_INET || ((const uint8_t *)&to->sin_addr)[0] != 192)
        return (int)syscall(SYS_connect, fd, addr, len);
    struct sockaddr_in local = {.sin_family = AF_INET,
                                .sin_port = htons(http_port),
                                .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    return (int)syscall(SYS_connect, fd, &local, sizeof local);
}
ssize_t sendto(int fd, const void *data, size_t n, int flags, const struct sockaddr *addr,
               socklen_t len)
{
    if (addr && addr->sa_family == AF_NETLINK) {
        route_seq = ((const struct nlmsghdr *)data)->nlmsg_seq;
        return (ssize_t)n;
    }
    if (fd != mapper || !addr)
        return (ssize_t)syscall(SYS_sendto, fd, data, n, flags, addr, len);
    const struct sockaddr_in *to = (const void *)addr;
    CHECK(nsent < SENT_MAX);
    memcpy(sent[nsent].ip, &to->sin_addr, 4);
    sent[nsent++].port = ntohs(to->sin_port);
    return (ssize_t)n;
}
/* The route dump's reply into buf: the default route through the gateway, then its end. */
static size_t route_reply(uint8_t *buf)
{
    const size_t attrs = NLMSG_LENGTH(sizeof(struct rtmsg)), route = attrs + 2 * RTA_LENGTH(4);
    memset(buf, 0, route + NLMSG_LENGTH(sizeof(int)));
    *(struct nlmsghdr *)(void *)buf =
        (struct nlmsghdr){(uint32_t)route, RTM_NEWROUTE, NLM_F_MULTI, route_seq, 0};
    *(struct rtmsg *)(void *)(buf + NLMSG_HDRLEN) =
        (struct rtmsg){.rtm_family = AF_INET, .rtm_table = RT_TABLE_MAIN, .rtm_type = RTN_UNICAST};
    const uint8_t *values[2] = {gateway_ip, self_ip};
    for (unsigned i = 0; i < 2; i++) {
        struct rtattr *a = (void *)(buf + attrs + i * RTA_LENGTH(4));
        *a = (struct rtattr){RTA_LENGTH(4), (uint16_t)(i ? RTA_PREFSRC : RTA_GATEWAY)};
        memcpy(RTA_DATA(a), values[i], 4);
    }
    *(struct nlmsghdr *)(void *)(buf + route) =
        (struct nlmsghdr){NLMSG_LENGTH(sizeof(int)), NLMSG_DONE, NLM_F_MULTI, route_seq, 0};
    route_seq = 0;
    return route + NLMSG_LENGTH(sizeof(int));
}
ssize_t recvfrom(int fd, void *buf, size_t n, int flags, struct sockaddr *src, socklen_t *len)
{
    if (route_seq && fd == route_fd) {
        CHECK(n >= 128);
        return (ssize_t)route_reply(buf);
    }
    ssize_t got = (ssize_t)syscall(SYS_recvfrom, fd, buf, n, flags, NULL, NULL);
    if (got >= 0 && src && fd == mapper) {
        struct sockaddr_in from = {.sin_family = AF_INET, .sin_port = htons(reply_port)};
        memcpy(&from.sin_addr, gateway_ip, 4);
        memcpy(src, &from, sizeof from);
        *len = sizeof from;
    }
    return got;
}

static int mapped_error = -1;
static struct netaddr external;
static void on_mapped(int error, const struct netaddr *address)
{
    mapped_error = error;
    external = address ? *address : (struct netaddr){0};
}
static int mapped(void)
{
    return mapped_error >= 0;
}

#define IP1 "urn:dslforum-org:service:WANIPConnection:1"
#define ENVELOPE(body) \
    "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\">" \
    "<s:Body>" body "</s:Body></s:Envelope>"

/* Accept the mapper's next connection on listener and read its whole request into request.
 * With a body, answer 200 with it and hang up; without, keep the connection open. Returns the
 * open connection, or -1 once answered. */
static int serve(int listener, char *request, size_t cap, const char *body)
{
    int fd = -1;
    for (int pass = 0; fd < 0 && pass < 2000; pass++) {
        union sockaddr_inet peer;
        fd = sock_tcp_accept(listener, &peer);
        if (fd < 0)
            loop_drive(1);
    }
    CHECK(fd >= 0);
    size_t got = 0;
    while (got < 4 || memcmp(request + got - 4, "\r\n\r\n", 4)) {
        CHECK(got < cap - 1);
        CHECK_INT(loop_drive_recv(fd, request + got, 1), 1);
        got++;
    }
    request[got] = 0;
    const char *length = strcasestr(request, "\r\ncontent-length: ");
    size_t want = length ? strtoul(length + 18, NULL, 10) : 0;
    CHECK(got + want < cap);
    CHECK_INT(loop_drive_recv(fd, request + got, want), want);
    request[got + want] = 0;
    if (!body)
        return fd;
    char reply[1024];
    size_t n = fmt(reply, sizeof reply, "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\n\r\n%s",
                   strlen(body), body);
    CHECK(n < sizeof reply);
    CHECK_INT(send(fd, reply, n, MSG_NOSIGNAL), n);
    close(fd);
    return -1;
}

static void answer_mapping(int listener)
{
    char request[4096];
    serve(listener, request, sizeof request,
          ENVELOPE("<u:GetExternalIPAddressResponse xmlns:u=\"" IP1 "\"><NewExternalIPAddress>"
                   "203.0.113.7</NewExternalIPAddress></u:GetExternalIPAddressResponse>"));
    CHECK(strstr(request, "#GetExternalIPAddress\""));
    serve(listener, request, sizeof request,
          ENVELOPE("<u:AddPortMappingResponse xmlns:u=\"" IP1 "\"/>"));
    CHECK(strstr(request, "#AddPortMapping\""));
    loop_drive_until(mapped, 2000);
    CHECK_INT(mapped_error, 0);
    char text[NETADDR_TEXT_MAX];
    netaddr_format(&external, text, sizeof text);
    CHECK_STR(text, "203.0.113.7");
}

static void expect_legacy_metric(unsigned count)
{
    if (!UTS_HAS_CLIENTMETRICS)
        return;
    static char text[65536];
    char line[64];
    fmt(line, sizeof line, "portmap_upnp_select_legacy %u\n", count);
    CHECK(metrics_client(text, sizeof text) < sizeof text);
    CHECK(strstr(text, line));
}

/* SSDP finds the IGD, whose description, address and AddPortMapping replies give a lease. */
static void map_with_upnp(int listener)
{
    static const char ssdp[] =
        "HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:5000/root.xml\r\n"
        "USN: uuid:igd::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
    CHECK(!portmap_start(LOCAL_PORT, on_mapped));
    reply_port = SSDP;
    CHECK_INT(send(gateway, ssdp, sizeof ssdp - 1, 0), sizeof ssdp - 1);
    char request[4096];
    serve(listener, request, sizeof request,
          "<?xml version=\"1.0\"?><root xmlns=\"urn:schemas-upnp-org:device-1-0\"><device>"
          "<service><serviceType>" IP1 "</serviceType><controlURL>/ctl</controlURL></service>"
          "</device></root>");
    CHECK(!strncmp(request, "GET /root.xml HTTP/1.1\r\n", 24));
    answer_mapping(listener);
}

/* A Location without a port names a root Go never fetches (netip.ParseAddrPort fails in
 * getUPnPRootDevice), so with no other root the attempt fails without a connection. */
static void test_location_without_port(int listener)
{
    static const char ssdp[] =
        "HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1/root.xml\r\n"
        "USN: uuid:igd::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
    CHECK(!portmap_start(LOCAL_PORT, on_mapped));
    reply_port = SSDP;
    CHECK_INT(send(gateway, ssdp, sizeof ssdp - 1, 0), sizeof ssdp - 1);
    loop_drive_until(mapped, 2000);
    union sockaddr_inet peer;
    CHECK(sock_tcp_accept(listener, &peer) < 0);
    CHECK_INT(mapped_error, ENOENT);
    portmap_stop();
    loop_drive(1);
    mapped_error = -1;
}

/* Link loss while the lease is being deleted from the old route ends the release: the next
 * network change probes the new route at once instead of waiting for the next probe. */
static void test_network_down_during_release(int listener)
{
    map_with_upnp(listener);
    expect_legacy_metric(1);
    mapped_error = -1;
    loop_drive(3600 * 1000);
    answer_mapping(listener);
    expect_legacy_metric(2);
    gateway_ip[2] = self_ip[2] = 2;
    portmap_network_change();
    CHECK_INT(mapped_error, ENETRESET);
    char request[4096];
    int deleting = serve(listener, request, sizeof request, NULL);
    CHECK(strstr(request, "#DeletePortMapping\""));
    portmap_network_down();
    nsent = 0;
    portmap_network_change();
    CHECK(nsent > 0);
    CHECK(!memcmp(sent[0].ip, gateway_ip, 4));
    CHECK_INT(sent[0].port, PXP);
    portmap_stop();
    loop_drive(1);
    CHECK_INT(mapped_error, ECANCELED);
    close(deleting);
}

int main(void)
{
    CHECK(!loop_init());
    struct netaddr local = listener_loopback(AF_INET);
    int listener = listener_open(&local, SOCK_NONBLOCK | SOCK_CLOEXEC);
    http_port = local.port;
    test_location_without_port(listener);
    test_network_down_during_release(listener);
    close(listener);
    return 0;
}
