/* magicsock's disco transmit side: a relay endpoint list as long as the parser accepts
 * reaches the peer whole, and a send to the DERP address without a node key, which
 * only a peer-supplied address can produce, is dropped. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/random.h"
#include "base/sock.h"
#include "crypto/crypto.h"
#include "magic/magic_disco_internal.h"
#include "magic/magic_internal.h"
#include "magic/magic_path.h"
#include "magic/magicsock.h"
#include "proto/disco.h"
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

static struct netmap nm;
static uint8_t arena[16384];
static uint8_t self_priv[32], self_pub[32], peer_priv[32], peer_pub[32];

static void packet(const struct magic_src *s, uint8_t *p, size_t n)
{
    (void)s;
    (void)p;
    (void)n;
}
static void keypair(uint8_t priv[32], uint8_t pub[32])
{
    crypto_x25519_generate(priv);
    crypto_x25519_base(pub, priv);
}
/* Self and one peer, whose disco key is its node key, so the peer has a path. */
static void apply(void)
{
    char key[73], disco[74], json[512];
    fmt_key(key, "nodekey:", peer_pub);
    fmt_key(disco, "discokey:", peer_pub);
    size_t n = fmt(json, sizeof json,
                   "{\"Node\":{\"ID\":1,\"Addresses\":[\"100.64.0.1/32\"]},\"Peers\":[{\"ID\":2,"
                   "\"Key\":\"%s\",\"DiscoKey\":\"%s\",\"Cap\":130,\"HomeDERP\":1,"
                   "\"Addresses\":[\"100.64.0.2/32\"]}]}",
                   key, disco);
    netmap_fixture(&nm, arena, sizeof arena, json, n);
    magic_set_config(KEY_AT(struct node_private, self_priv), &nm);
}
/* A CallMeMaybeVia with n endpoints sent to the peer's UDP socket opens there whole. */
static void test_endpoints(int fd, const struct netaddr *to, const struct disco_shared *shared,
                           size_t n)
{
    static struct disco_msg m, got;
    memset(&m, 0, sizeof m);
    m.type = DISCO_CALL_ME_MAYBE_VIA;
    random_bytes(m.relay.server_key.b, 32);
    m.relay.vni = 7;
    m.relay.lamport_id = 1;
    for (size_t i = 0; i < n; i++)
        m.endpoints[i] = (struct netaddr){
            .family = AF_INET, .ip = {192, 0, 2, (uint8_t)i}, .port = (uint16_t)(1000 + i)};
    m.nendpoints = n;
    CHECK(!magic_disco_send(shared, &(struct magic_addr){.ap = *to}, NULL, &m));
    struct disco_shared peer_shared;
    uint8_t pkt[2048];
    ssize_t len = recv(fd, pkt, sizeof pkt, 0);
    CHECK(len > 0);
    CHECK(!crypto_box_beforenm(peer_shared.b, magic_disco_public()->b, peer_priv));
    CHECK(!disco_open(&got, pkt, (size_t)len, &peer_shared));
    CHECK(got.type == DISCO_CALL_ME_MAYBE_VIA && got.nendpoints == n);
    CHECK(!memcmp(got.endpoints, m.endpoints, n * sizeof *m.endpoints));
}
int main(void)
{
    CHECK(!setenv("TS_DISABLE_PORTMAPPER", "1", 1));
    static const struct magic_cb cb = {.recv = packet};
    CHECK(!loop_init());
    CHECK(!magic_init(0, &cb));
    const struct netlink_change up = {.any_up = true};
    magic_network_change(&up);
    keypair(self_priv, self_pub);
    keypair(peer_priv, peer_pub);
    apply();
    CHECK(magic_path_get(KEY_AT(struct node_public, peer_pub)));
    struct disco_shared shared;
    CHECK(!magic_disco_shared_key(&shared, KEY_AT(struct disco_public, peer_pub)));

    int fd = sock_udp_bind(AF_INET, 0);
    CHECK(fd >= 0);
    struct sockaddr_in a;
    socklen_t alen = sizeof a;
    CHECK(!getsockname(fd, (struct sockaddr *)&a, &alen));
    struct timeval timeout = {.tv_sec = 1};
    CHECK(!setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout));
    const struct netaddr to = {.family = AF_INET, .ip = {127, 0, 0, 1}, .port = ntohs(a.sin_port)};
    test_endpoints(fd, &to, &shared, 18);
    test_endpoints(fd, &to, &shared, DISCO_MAX_ENDPOINTS);

    /* A Bind to the DERP address of no region, and of region 1, with no node key. */
    struct disco_msg bind = {.type = DISCO_BIND_UDP_RELAY_ENDPOINT, .bind = {.vni = 7}};
    static const uint16_t regions[] = {999, 1};
    for (size_t i = 0; i < 2; i++)
        CHECK(magic_disco_send(&shared,
                               &(struct magic_addr){.ap = magic_derp_addr(regions[i]), .vni = 7},
                               NULL, &bind) == -1);
    magic_close();
    close(fd);
    return 0;
}
