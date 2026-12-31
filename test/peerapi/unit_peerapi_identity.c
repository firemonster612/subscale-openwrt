/* PeerAPI knows a client only by a node's own address, as LocalBackend.WhoIs: a source
 * that an accepted subnet route or the selected exit node covers is no peer. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/loop_drive.h"
#include "base/bytes.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/loop.h"
#include "base/sock.h"
#include "crypto/crypto.h"
#include "engine/engine.h"
#include "peerapi/peerapi_internal.h"
#include <errno.h>
#include <string.h>
#include <unistd.h>

static struct netmap map;
static uint8_t arena[8192];
static struct loop_fd client;
static char reply[4096];
static size_t received;
static int closed_error;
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
    closed_error = n ? errno : 0;
    loop_stop();
}
/* Connect from source; send request, or with NULL send nothing and wait for the close. */
static void ask(const char *source, const char *request)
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
    if (request)
        CHECK(send(client.fd, request, strlen(request), MSG_NOSIGNAL) == (ssize_t)strlen(request));
    received = 0;
    reply[0] = 0;
    client.events = EPOLLIN;
    client.cb = read_reply;
    CHECK(!loop_add(&client));
    loop_drive_run(2000);
    loop_del(&client);
    close(client.fd);
}
static const struct nm_node *routed(const char *text)
{
    struct netaddr ip;
    CHECK(!netaddr_parse(&ip, text));
    return engine_peer_for_ip(&map, &ip);
}
/* peerapi_accept as the listener calls it: a stream, or CONN_REFUSE for no node. */
static struct conn *accept_from(const char *text)
{
    struct netaddr ip;
    CHECK(!netaddr_parse(&ip, text));
    return peerapi_accept(NULL, &ip);
}
static void refused(const char *source)
{
    CHECK(routed(source)); /* the route-aware lookup would name the router */
    ask(source, NULL);
    CHECK(!received && !closed_error); /* closed in order, as ServeConn's c.Close */
}
int main(void)
{
    static const struct engine_cb cb;
    CHECK(!loop_init() && !engine_init(NULL, 0, &cb));
    conn_init("lo");
    struct node_private priv = {{1}};
    uint8_t pub[32], peer_priv[32] = {8, 7}, peer_pub[32];
    crypto_x25519_base(pub, priv.b);
    crypto_x25519_base(peer_pub, peer_priv);
    char key[65], peer_key[65], json[1536];
    hex_encode(key, pub, 32);
    hex_encode(peer_key, peer_pub, 32);
    /* A same-user peer that routes a subnet of each family and offers itself as exit node. */
    size_t n =
        fmt(json, sizeof json,
            "{\"Node\":{\"ID\":1,\"User\":1,\"Key\":\"nodekey:%s\",\"Addresses\":[\"127.0.0.1/32\","
            "\"fd7a:115c:a1e0::1/128\"]},\"Peers\":[{\"ID\":2,\"StableID\":\"p2\",\"User\":1,"
            "\"Key\":\"nodekey:%s\",\"Addresses\":[\"127.0.0.2/32\",\"fd7a:115c:a1e0::2/128\"],"
            "\"AllowedIPs\":[\"127.0.0.2/32\",\"fd7a:115c:a1e0::2/128\",\"127.0.1.0/24\","
            "\"fd00:1::/64\",\"0.0.0.0/0\",\"::/0\"],\"PrimaryRoutes\":[\"127.0.1.0/24\","
            "\"fd00:1::/64\",\"0.0.0.0/0\",\"::/0\"],\"HomeDERP\":1,\"DiscoKey\":\"discokey:"
            "0101010101010101010101010101010101010101010101010101010101010101\"}]}",
            key, peer_key);
    netmap_fixture(&map, arena, sizeof arena, json, n);
    static struct ipn_prefs accept_routes = {.route_all = 1};
    static struct ipn_prefs exit_node = {.exit_node_id = "p2"};
    engine_reconfig(&map, &priv, &accept_routes);
    CHECK(peerapi_reconfig(&map, &accept_routes));
    port = peerapi_port(&(struct netaddr){.family = AF_INET, .ip = {127, 0, 0, 1}});
    CHECK(port);

    ask("127.0.0.2", "GET / HTTP/1.1\r\nHost: peer\r\n\r\n");
    CHECK(strstr(reply, "You are the owner of this node."));
    refused("127.0.1.77");
    CHECK(!routed("127.0.2.5"));
    ask("127.0.2.5", NULL);
    CHECK(!received && !closed_error);
    struct conn *own = accept_from("fd7a:115c:a1e0::2");
    CHECK(own && own != CONN_REFUSE);
    CHECK(routed("fd00:1::77") && accept_from("fd00:1::77") == CONN_REFUSE);

    engine_reconfig(&map, &priv, &exit_node);
    refused("127.0.2.5");
    CHECK(routed("2001:db8::5") && accept_from("2001:db8::5") == CONN_REFUSE);
    ask("127.0.0.2", "GET / HTTP/1.1\r\nHost: peer\r\n\r\n");
    CHECK(strstr(reply, "You are the owner of this node."));

    CHECK(peerapi_reconfig(NULL, NULL));
    engine_close();
    return 0;
}
