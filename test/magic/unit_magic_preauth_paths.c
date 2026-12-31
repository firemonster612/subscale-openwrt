/* A disco envelope whose box does not open costs nothing that lasts: it takes, evicts and
 * refreshes no path, and each peer disco key's shared secret is derived once however many
 * forged envelopes name it, the active key or the other one (discoInfo). A genuine ping
 * from a peer without a path still gets one. X25519s are counted through --wrap
 * (WRAP_unit_magic_preauth_paths in mk/unit.mk). */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/clock.h"
#include "../support/wrap.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/random.h"
#include "crypto/crypto.h"
#include "disco_peer_fixture.h"
#include "magic/magic_internal.h"
#include "magic/magic_path.h"
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#define PEERS (MAGIC_PATHS + 1)

static unsigned derived;
int __real_crypto_box_beforenm(uint8_t k[32], const uint8_t pub[32], const uint8_t priv[32]);
int __wrap_crypto_box_beforenm(uint8_t k[32], const uint8_t pub[32], const uint8_t priv[32])
{
    derived++;
    return __real_crypto_box_beforenm(k, pub, priv);
}
WRAP_STUB(crypto_box_beforenm);

static void recv_packet(const struct magic_src *src, uint8_t *pkt, size_t n)
{
    (void)src;
    (void)pkt;
    (void)n;
}

static struct node_private self_key;
static struct disco_peer peers[PEERS];
static struct netmap nm;
static uint8_t arena[PEERS * 2048];
static char json[PEERS * 320];
static const struct magic_src from_udp = {
    .addr = {.family = AF_INET, .ip = {203, 0, 113, 7}, .port = 4242}};

static void apply(void)
{
    char key[73], disco[74];
    fmt_key(key, "nodekey:", self_key.b);
    size_t n = fmt(json, sizeof json,
                   "{\"Node\":{\"ID\":1,\"User\":1,\"Key\":\"%s\",\"Addresses\":"
                   "[\"100.64.0.1/32\"]},\"Peers\":[",
                   key);
    for (size_t i = 0; i < PEERS; i++) {
        fmt_key(key, "nodekey:", peers[i].node.b);
        fmt_key(disco, "discokey:", peers[i].disco.b);
        n +=
            fmt(json + n, sizeof json - n,
                "%s{\"ID\":%u,\"User\":1,\"Key\":\"%s\",\"DiscoKey\":\"%s\",\"HomeDERP\":1,"
                "\"Addresses\":[\"100.65.%u.%u/32\"]}",
                i ? "," : "", (unsigned)i + 2, key, disco, (unsigned)(i >> 8), (unsigned)(i & 255));
    }
    n += fmt(json + n, sizeof json - n, "]}");
    CHECK(n < sizeof json - 1);
    netmap_fixture(&nm, arena, sizeof arena, json, n);
    magic_set_config(&self_key, &nm);
}
static unsigned paths_used(void)
{
    unsigned n = 0;
    for (struct path *p = NULL; (p = magic_path_next(p));)
        n++;
    return n;
}
/* A ping naming sender's disco key, sealed with a key that is not its. Returns the
 * X25519s magicsock did for it. */
static unsigned forge(const struct disco_public *sender)
{
    struct disco_peer forger = {.disco = *sender};
    random_bytes(forger.disco_priv.b, sizeof forger.disco_priv.b);
    struct disco_msg ping = disco_peer_ping(&forger);
    uint8_t pkt[256];
    size_t n = disco_peer_seal(&forger, &ping, pkt, sizeof pkt);
    unsigned before = derived;
    magic_input(&from_udp, pkt, n);
    return derived - before;
}

int main(void)
{
    CHECK(!setenv("TS_DISABLE_PORTMAPPER", "1", 1));
    static const struct magic_cb cb = {.recv = recv_packet};
    CHECK(!loop_init());
    CHECK(!magic_init(0, &cb));
    random_bytes(self_key.b, sizeof self_key.b);
    for (unsigned i = 0; i < PEERS; i++)
        disco_peer_new(&peers[i]);
    apply();
    CHECK_INT(paths_used(), 0);
    /* Forged envelopes under every peer's key take no slot; each key costs one X25519. */
    for (unsigned i = 0; i < MAGIC_PATHS; i++) {
        CHECK(forge(&peers[i].disco) <= 1);
        CHECK(!forge(&peers[i].disco));
    }
    CHECK_INT(paths_used(), 0);
    CHECK(magic_path_get(&peers[MAGIC_PATHS].node));
    magic_paths_clear();
    /* A genuine ping from a peer without a path takes one, without deriving again. */
    struct disco_msg ping = disco_peer_ping(&peers[0]);
    uint8_t pkt[256];
    size_t n = disco_peer_seal(&peers[0], &ping, pkt, sizeof pkt);
    unsigned before = derived;
    magic_input(&from_udp, pkt, n);
    CHECK_INT(derived - before, 0);
    struct path *p = magic_path_find(&peers[0].node);
    CHECK(p && paths_used() == 1);
    /* The key advertised over TSMP becomes active and control's the other one. Forgeries
     * under either derive nothing more and leave the path as it was. */
    struct disco_peer advertised = peers[0];
    disco_peer_new_disco(&advertised);
    magic_tsmp_disco_key(&peers[0].node, &advertised.disco);
    CHECK(magic_path_has_disco(p, &peers[0].disco) && magic_path_has_disco(p, &advertised.disco));
    uint64_t used = p->last_used;
    test_clock_skip(1000);
    CHECK(!forge(&peers[0].disco) && !forge(&peers[0].disco) && !forge(&advertised.disco));
    CHECK(p->last_used == used && key_disco_equal(&p->disco, &advertised.disco));
    magic_close();
    return 0;
}
