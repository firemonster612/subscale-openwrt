/* Exercise the public PeerAPI listeners over real loopback HTTP connections. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/loop_drive.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/parse.h"
#include "base/sock.h"
#include "conn/conn.h"
#include "peerapi/peerapi.h"
#include "peerapi_tun.h"
#include "proto/json_write.h"
#include <errno.h>
#include <string.h>
#include <unistd.h>

static struct netmap map;
static uint8_t arena[8192];
static struct loop_fd client;
static char reply[4096];
static size_t received;
static uint16_t port;
static void read_reply(struct loop_fd *fd, uint32_t events)
{
    (void)events;
    ssize_t n = recv(fd->fd, reply + received, sizeof reply - received - 1, 0);
    if (n < 0 && (errno == EAGAIN || errno == EINTR))
        return;
    if (n > 0) {
        received += (size_t)n;
        reply[received] = 0;
        return;
    }
    loop_stop();
}
static void ask(const char *source, const char *request, const char *expected)
{
    client.fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(client.fd >= 0);
    struct netaddr ip;
    union sockaddr_inet addr;
    CHECK(!netaddr_parse(&ip, source));
    socklen_t len = netaddr_sockaddr(&ip, &addr);
    CHECK(!bind(client.fd, &addr.sa, len));
    CHECK(!netaddr_parse(&ip, "127.0.0.1"));
    ip.port = port;
    len = netaddr_sockaddr(&ip, &addr);
    CHECK(!connect(client.fd, &addr.sa, len));
    CHECK(send(client.fd, request, strlen(request), MSG_NOSIGNAL) == (ssize_t)strlen(request));
    received = 0;
    reply[0] = 0;
    client.events = EPOLLIN;
    client.cb = read_reply;
    CHECK(!loop_add(&client));
    loop_drive_run(2000);
    loop_del(&client);
    close(client.fd);
    CHECK(expected ? strstr(reply, expected) != NULL : received == 0);
    if (!strncmp(request, "HEAD ", 5)) {
        char *body = strstr(reply, "\r\n\r\n");
        CHECK(body && body[4] == 0);
        CHECK(strstr(reply, "Content-Length: "));
    }
}
int main(void)
{
    CHECK(!loop_init());
    peerapi_tun_init();
    static const char json[] = "{\"Node\":{\"ID\":1,\"User\":1,\"Addresses\":[\"127.0.0.1/32\"],"
                               "\"CapMap\":{\"https://tailscale.com/cap/debug\":[]}},"
                               "\"Peers\":[{\"ID\":2,\"User\":2,\"CapMap\":{\"exit-dns-test\":[]},"
                               "\"Addresses\":[\"127.0.0.2/32\"]}],"
                               "\"DNSConfig\":{\"Resolvers\":[{\"Addr\":\"100.100.100.100\"}]}}";
    netmap_fixture(&map, arena, sizeof arena, json, sizeof json - 1);
    struct netaddr source;
    CHECK(!netaddr_parse(&source, "127.0.0.2"));
    CHECK(netmap_source_has_cap(&map, &source, "exit-dns-test"));
    CHECK(!netmap_source_has_cap(&map, &source, "absent"));
    CHECK(!netaddr_parse(&source, "127.0.0.3"));
    CHECK(!netmap_source_has_cap(&map, &source, "exit-dns-test"));
    static struct ipn_prefs prefs;
    CHECK(peerapi_reconfig(&map, &prefs));
    char services[1024];
    struct json_w w;
    json_w_init(&w, services, sizeof services - 1);
    json_obj(&w);
    peerapi_services(&w, NULL);
    json_obj_end(&w);
    services[w.len] = 0;
    CHECK(strstr(services, "peerapi-dns-proxy"));
    char *value = strstr(services, "\"Port\":");
    CHECK(value);
    uint64_t number;
    value += 7;
    CHECK(!parse_u64(value, strspn(value, "0123456789"), 10, &number));
    port = (uint16_t)number;
    struct netaddr listener = {.family = AF_INET, .ip = {127, 0, 0, 1}, .port = port};
    CHECK(conn_unfiltered(&listener));
    ask("127.0.0.2", "GET /dns-query HTTP/1.1\r\nHost: peer\r\n\r\n", "DNS access denied\n");
    ask("127.0.0.2", "GET /v0/dnsfwd HTTP/1.1\r\nHost: peer\r\n\r\n",
        UTS_HAS_DEBUG ? "denied; no debug access\n" : "unsupported peerapi path\n");
    ask("127.0.0.2", "POST /v0/doctor HTTP/1.1\r\nHost: peer\r\n\r\n",
        UTS_HAS_DOCTOR ? "denied; no debug access\n" : "unsupported peerapi path\n");
    if (UTS_HAS_DOCTOR) {
        static const char grant[] = "{\"PacketFilter\":[{\"SrcIPs\":[\"127.0.0.2\"],\"CapGrant\":[{"
                                    "\"Dsts\":[\"127.0.0.1/32\"],"
                                    "\"CapMap\":{\"https://tailscale.com/cap/debug-peer\":[]}}]}]}";
        netmap_apply(&map, grant, sizeof grant - 1);
        peerapi_reconfig(&map, &prefs);
        ask("127.0.0.2", "POST /v0/doctor HTTP/1.1\r\nHost: peer\r\n\r\n",
            "<h1>Doctor Output</h1>\n<pre>\n");
        CHECK(strstr(reply, "Content-Type: text/html; charset=utf-8\r\n"));
        CHECK(strstr(reply, "dns-resolvers: resolver 0 is a Tailscale address: &amp;{"));
        CHECK(strstr(reply, "</pre>\n"));
    }
    ask("127.0.0.2", "GET / HTTP/1.1\r\nHost: attacker\r\n\r\n", "invalid peerapi request\n");
    ask("127.0.0.2", "GET / HTTP/1.1\r\nHost: peer\r\n\r\n", "<h1>Hello,");
    ask("127.0.0.2", "HEAD / HTTP/1.1\r\nHost: peer\r\n\r\n", "200 OK");
    ask("127.0.0.2", "GET /unknown HTTP/1.1\r\nHost: peer\r\n\r\n", "unsupported peerapi path\n");
    ask("127.0.0.3", "GET / HTTP/1.1\r\nHost: peer\r\n\r\n", NULL);
    CHECK(peerapi_reconfig(NULL, NULL));
    CHECK(!conn_unfiltered(&listener));
    return 0;
}
