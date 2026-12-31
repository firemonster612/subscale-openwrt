/* Userspace PeerAPI binds one wildcard socket on lo and advertises its port for every IP. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/loop_drive.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/parse.h"
#include "base/sock.h"
#include "conn/conn.h"
#include "engine/engine.h"
#include "peerapi/peerapi.h"
#include "proto/json_write.h"
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static struct netmap map;
static uint8_t arena[4096];
static struct ipn_prefs prefs;
static struct conn client;
static char reply[2048];
static size_t received;
static void ready(struct conn *c, unsigned events)
{
    if (events & CONN_OUT) {
        static const char request[] = "GET / HTTP/1.1\r\nHost: peer\r\n\r\n";
        CHECK(conn_write(c, request, sizeof request - 1) == sizeof request - 1);
        conn_shutdown(c);
    }
    if (events & (CONN_IN | CONN_HUP)) {
        ssize_t n;
        while ((n = conn_read(c, reply + received, sizeof reply - received - 1)) > 0)
            received += (size_t)n;
        CHECK(!n || errno == EAGAIN);
        if (!n) {
            reply[received] = 0;
            CHECK(strstr(reply, "200 OK") && strstr(reply, "<h1>Hello,"));
            conn_close(c);
            loop_stop();
        }
    }
}
static uint16_t configure(const char *ip)
{
    char json[512];
    size_t n = fmt(json, sizeof json,
                   "{\"Node\":{\"ID\":1,\"User\":1,\"Addresses\":[\"%s/32\","
                   "\"fd7a:115c:a1e0::1/128\"]},\"Peers\":[{\"ID\":2,\"User\":2,"
                   "\"Addresses\":[\"127.0.0.1/32\"]}]}",
                   ip);
    netmap_apply(&map, json, n);
    CHECK(peerapi_reconfig(&map, &prefs));
    CHECK(!peerapi_reconfig(&map, &prefs));
    struct json_w w;
    json_w_init(&w, json, sizeof json - 1);
    json_obj(&w);
    peerapi_services(&w, NULL);
    json_obj_end(&w);
    json[w.len] = 0;
    CHECK(strstr(json, "peerapi4") && strstr(json, "peerapi6"));
    uint64_t first = 0;
    unsigned count = 0;
    for (const char *p = json; (p = strstr(p, "\"Port\":"));) {
        p += 7;
        uint64_t port;
        CHECK(!parse_u64(p, strspn(p, "0123456789"), 10, &port));
        if (!count)
            first = port;
        CHECK(port == (count++ < 2 ? first : 1));
    }
    CHECK(count == 3 && first > 1 && first <= 65535);
    struct netaddr v6;
    CHECK(!netaddr_parse(&v6, "fd7a:115c:a1e0::1"));
    v6.port = (uint16_t)first;
    CHECK(conn_unfiltered(&v6));
    return (uint16_t)first;
}
/* Peers arrive through netstack, so the kernel socket is bound to lo, as the
 * reference's initListenConfigTun with no tunnel: another interface's address
 * finds no socket. */
static void off_loopback(uint16_t port)
{
    struct ifaddrs *list;
    CHECK(!getifaddrs(&list));
    for (const struct ifaddrs *a = list; a; a = a->ifa_next) {
        if (!a->ifa_addr || (a->ifa_flags & IFF_LOOPBACK) ||
            (a->ifa_addr->sa_family != AF_INET && a->ifa_addr->sa_family != AF_INET6))
            continue;
        union sockaddr_inet addr = {0};
        memcpy(&addr, a->ifa_addr,
               a->ifa_addr->sa_family == AF_INET ? sizeof addr.v4 : sizeof addr.v6);
        struct netaddr ip = netaddr_from_sockaddr(&addr);
        if (ip.family == AF_INET6 && ip.ip[0] == 0xfe)
            continue; /* link-local needs a scope */
        ip.port = port;
        socklen_t len = netaddr_sockaddr(&ip, &addr);
        int fd = socket(ip.family, SOCK_STREAM | SOCK_CLOEXEC, 0);
        CHECK(fd >= 0);
        CHECK(connect(fd, &addr.sa, len) < 0 && errno == ECONNREFUSED);
        close(fd);
    }
    freeifaddrs(list);
}
static void ask(uint16_t port)
{
    struct netaddr dst;
    CHECK(!netaddr_parse(&dst, "127.0.0.1"));
    dst.port = port;
    client.ready = ready;
    received = 0;
    CHECK(!conn_dial(&client, &dst));
    loop_drive_run(2000);
}
int main(void)
{
    CHECK(!loop_init());
    static const struct engine_cb cb;
    CHECK(!engine_init(NULL, 0, &cb));
    conn_init(NULL);
    netmap_init(&map, arena, sizeof arena);
    uint16_t port = configure("100.64.0.1");
    ask(port);
    off_loopback(port);
    ask(configure("100.64.0.2"));
    CHECK(peerapi_reconfig(NULL, NULL));
    engine_close();
    return 0;
}
