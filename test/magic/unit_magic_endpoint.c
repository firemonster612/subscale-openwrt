/* One peer's path: which candidate endpoints fit its fixed slots, what a disco key
 * change keeps, which send errors drop the direct path, where `tailscale ping` goes
 * over DERP and which DERP pings get a pong. The test stands in for magic_disco_tx.c,
 * records every disco message magicsock sends, and plays the peer: it answers those
 * messages under the peer's disco key and reads the path back as magic_peer_path reports it. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/random.h"
#include "disco_peer_fixture.h"
#include "magic/magic_debug.h"
#include "magic/magic_disco_internal.h"
#include "magic/magic_internal.h"
#include "magic/magic_path.h"
#include "proto/disco.h"
#include "tailcfg/tailcfg.h"
#include <errno.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include "disco_send_fixture.h"

static void recv_packet(const struct magic_src *src, uint8_t *pkt, size_t n)
{
    (void)src;
    (void)pkt;
    (void)n;
}

static struct node_private self_key;
/* The peer, with the disco key netmaps give it. */
static struct disco_peer peer;
static struct netmap nm;
static uint8_t arena[16384];
static char json[4096];
static bool peer_mtu;

/* Self and one peer with home region home and endpoints 198.51.100.1 to .neps. */
static void apply(unsigned neps, unsigned home)
{
    char key[73], disco[74];
    fmt_key(key, "nodekey:", self_key.b);
    size_t n = fmt(json, sizeof json,
                   "{\"Node\":{\"ID\":1,\"User\":1,\"Key\":\"%s\",\"Addresses\":"
                   "[\"100.64.0.1/32\"],\"CapMap\":{%s}},\"Peers\":[",
                   key, peer_mtu ? "\"peer-mtu-enable\":[]" : "");
    fmt_key(key, "nodekey:", peer.node.b);
    key_disco_text(disco, &peer.disco);
    n += fmt(json + n, sizeof json - n,
             "{\"ID\":2,\"User\":1,\"Key\":\"%s\",\"DiscoKey\":\"%s\",\"HomeDERP\":%u,"
             "\"Addresses\":[\"100.64.0.2/32\"],\"Endpoints\":[",
             key, disco, home);
    for (unsigned i = 1; i <= neps; i++)
        n += fmt(json + n, sizeof json - n, "%s\"198.51.100.%u:41641\"", i > 1 ? "," : "", i);
    n += fmt(json + n, sizeof json - n, "]}]}");
    CHECK(n < sizeof json - 1);
    netmap_fixture(&nm, arena, sizeof arena, json, n);
    magic_set_config(&self_key, &nm);
}
/* A new identity and then apply's netmap: the peer's path starts empty. */
static void fresh(unsigned neps, unsigned home)
{
    magic_set_config(NULL, NULL);
    apply(neps, home);
}
/* Netmap endpoint 198.51.100.i. */
static struct netaddr ep_addr(unsigned i)
{
    return (struct netaddr){.family = AF_INET, .ip = {198, 51, 100, (uint8_t)i}, .port = 41641};
}
/* The candidate slot holding netmap endpoint 198.51.100.i, or NULL. */
static struct ep *nm_ep(struct path *p, unsigned i)
{
    struct netaddr a = ep_addr(i);
    return magic_ep_find(p, &a);
}
/* m sealed under as's disco key, arriving from src. */
static void disco_from_key(const struct disco_peer *as, const struct magic_src *src,
                           const struct disco_msg *m)
{
    uint8_t pkt[512];
    size_t n = disco_peer_seal(as, m, pkt, sizeof pkt);
    CHECK(magic_disco_input(src, pkt, n));
}
static void disco_from(const struct magic_src *src, const struct disco_msg *m)
{
    disco_from_key(&peer, src, m);
}
static void ping_from(const struct magic_src *src)
{
    const struct disco_msg m = disco_peer_ping(&peer);
    disco_from(src, &m);
}
static unsigned answered;
static void on_pong(void *ctx, const struct magic_addr *via, uint64_t latency_us)
{
    (void)ctx;
    (void)via;
    (void)latency_us;
    answered++;
}
/* The last ping magicsock sent to a, or NULL. */
static const struct disco_send_entry *ping_to(const struct netaddr *a)
{
    for (size_t i = disco_send_count; i-- > 0;)
        if (disco_send_log[i].m.type == DISCO_PING && netaddr_equal(&disco_send_log[i].to.ap, a))
            return &disco_send_log[i];
    return NULL;
}
/* `tailscale ping` the peer, which answers from a under as's key: the path is trusted to a. */
static void trust_from(const struct disco_peer *as, const struct netaddr *a)
{
    unsigned before = answered;
    magic_ping(&peer.node, 0, on_pong, NULL);
    const struct disco_send_entry *ping = ping_to(a);
    CHECK(ping);
    const struct disco_msg pong = disco_peer_pong(&ping->m, a);
    disco_from_key(as, &(struct magic_src){.addr = *a}, &pong);
    CHECK(answered == before + 1);
}
/* The trusted direct path magicsock reports for the peer, empty for none. */
static const char *trusted(void)
{
    static char cur[MAGIC_ADDR_TEXT];
    char relay[MAGIC_ADDR_TEXT];
    magic_peer_path(&peer.node, cur, relay);
    return cur;
}
/* Whether the box key between magicsock and as's disco key sealed what magicsock sent last. */
static int sealed_for(const struct disco_peer *as)
{
    struct disco_shared shared;
    CHECK(disco_send_count && !key_disco_shared(&shared, &as->disco_priv, magic_disco_public()));
    return !memcmp(&disco_send_log[disco_send_count - 1].shared, &shared, sizeof shared);
}
/* The disco key magicsock uses for the peer is as's: its next `tailscale ping` is sealed so. */
static int active_key(const struct disco_peer *as)
{
    magic_ping(&peer.node, 0, NULL, NULL);
    return sealed_for(as);
}
static size_t pings(void)
{
    size_t n = 0;
    for (size_t i = 0; i < disco_send_count; i++)
        n += disco_send_log[i].m.type == DISCO_PING;
    return n;
}

/* With more netmap or CallMeMaybe endpoints than slots, the first ones stay, netmap
 * after netmap; an endpoint the peer pinged us from displaces the last of them. */
static void test_endpoint_cap(void)
{
    apply(0, 1);
    struct path *p = magic_path_get(&peer.node);
    CHECK(p);
    struct disco_msg cmm = {.type = DISCO_CALL_ME_MAYBE, .nendpoints = PATH_EPS + 2};
    for (unsigned i = 0; i < cmm.nendpoints; i++)
        cmm.endpoints[i] = ep_addr(i + 1);
    disco_from(&(struct magic_src){.addr = magic_derp_addr(1), .derp_node = &peer.node}, &cmm);
    for (unsigned i = 1; i <= PATH_EPS + 2; i++)
        CHECK(!nm_ep(p, i) == (i > PATH_EPS));
    for (int round = 0; round < 3; round++) {
        apply(PATH_EPS + 2, 1);
        for (unsigned i = 1; i <= PATH_EPS + 2; i++)
            CHECK(!nm_ep(p, i) == (i > PATH_EPS));
    }
    struct netaddr learned = {.family = AF_INET, .ip = {203, 0, 113, 9}, .port = 7};
    ping_from(&(struct magic_src){.addr = learned});
    CHECK(magic_ep_find(p, &learned) && !nm_ep(p, PATH_EPS));
    CHECK(nm_ep(p, 1));

    /* The peer pings from endpoint 8 and answers our ping on 7; then 7 stops being best. */
    fresh(PATH_EPS + 2, 1);
    p = magic_path_get(&peer.node);
    CHECK(p);
    ping_from(&(struct magic_src){.addr = ep_addr(PATH_EPS)});
    const struct netaddr heard = ep_addr(PATH_EPS - 1);
    trust_from(&peer, &heard);
    CHECK_STR(trusted(), "198.51.100.7:41641");
    magic_path_clear_best(p);

    cmm.nendpoints = 1;
    cmm.endpoints[0] = ep_addr(PATH_EPS + 2);
    disco_from(&(struct magic_src){.addr = magic_derp_addr(1), .derp_node = &peer.node}, &cmm);
    CHECK(!nm_ep(p, PATH_EPS + 2));
    for (unsigned i = 0; i < PATH_EPS; i++)
        cmm.endpoints[i] = (struct netaddr){
            .family = AF_INET, .ip = {203, 0, 113, (uint8_t)(i + 1)}, .port = 41641};
    disco_from(&(struct magic_src){.addr = magic_derp_addr(1), .derp_node = &peer.node}, &cmm);
    CHECK(magic_ep_find(p, &cmm.endpoints[0]));
    CHECK(!nm_ep(p, PATH_EPS - 2) && nm_ep(p, PATH_EPS - 3));
    cmm.nendpoints = PATH_EPS;
    disco_from(&(struct magic_src){.addr = magic_derp_addr(1), .derp_node = &peer.node}, &cmm);
    for (unsigned i = 0; i < PATH_EPS; i++)
        CHECK(!!magic_ep_find(p, &cmm.endpoints[i]) == (i < PATH_EPS - 3));
    CHECK(nm_ep(p, 1) && nm_ep(p, PATH_EPS - 1) && nm_ep(p, PATH_EPS));
}

/* discoPing to a peer with every candidate slot filled pings each candidate and DERP, and
 * keeps each ping until its pong: the first candidate's answer makes it the trusted path. */
static void test_full_ping_round(void)
{
    fresh(PATH_EPS, 1);
    disco_send_count = 0;
    const struct netaddr first = ep_addr(1);
    trust_from(&peer, &first);
    CHECK(pings() == PATH_EPS + 1);
    CHECK_STR(trusted(), "198.51.100.1:41641");
}

static void test_pmtu_probes(void)
{
    const size_t v4[] = {1252, 1332, 1372, 1472, 7972, 8972};
    const size_t v6[] = {1232, 1312, 1352, 1452, 7952, 8952};
    const struct magic_src ipv4 = {.addr = ep_addr(1)};
    struct magic_src ipv6 = {0};
    CHECK(!netaddr_parse_port(&ipv6.addr, "[2001:db8::1]:41641"));
    peer_mtu = true;
    fresh(1, 1);
    ping_from(&ipv6);
    disco_send_count = 0;
    unsigned before = answered;
    magic_ping(&peer.node, 0, on_pong, NULL);
    size_t n4 = 0, n6 = 0, derp = 0;
    const struct disco_msg *small = NULL, *medium = NULL;
    for (size_t i = 0; i < disco_send_count; i++) {
        const struct disco_send_entry *sent = &disco_send_log[i];
        CHECK(sent->m.type == DISCO_PING);
        size_t size = DISCO_PING_SIZE + sent->m.padding;
        if (magic_is_derp(&sent->to.ap)) {
            CHECK(!sent->m.padding);
            derp++;
        } else if (sent->to.ap.family == AF_INET) {
            if (!n4)
                small = &sent->m;
            if (size == 1472)
                medium = &sent->m;
            CHECK(n4 < sizeof v4 / sizeof *v4 && size == v4[n4++]);
        } else {
            CHECK(n6 < sizeof v6 / sizeof *v6 && size == v6[n6++]);
        }
    }
    CHECK(n4 == 6 && n6 == 6 && derp == 1);
    const struct disco_msg large = disco_peer_pong(&ping_to(&ipv4.addr)->m, &ipv4.addr);
    disco_from(&ipv4, &large);
    const struct disco_msg lower = disco_peer_pong(small, &ipv4.addr);
    disco_from(&ipv4, &lower);
    CHECK(answered == before + 1);
    struct path *p = magic_path_get(&peer.node);
    CHECK(p->best.mtu == 9000);
    magic_path_clear_best(p);
    const struct disco_msg middle = disco_peer_pong(medium, &ipv4.addr);
    disco_from(&ipv4, &middle);
    CHECK(p->best.mtu == 1500);
    disco_send_count = 0;
    magic_send_pings(p, loop_now(), 0);
    CHECK(pings() == n4 + n6);
    peer_mtu = false;
    apply(1, 1);
    CHECK(!*trusted());
}

/* Only EHOSTUNREACH on a send drops the direct path, as isBadEndpointErr on Linux. */
static void test_send_errors(void)
{
    fresh(1, 1);
    struct path *p = magic_path_get(&peer.node);
    const struct magic_addr best = {.ap = ep_addr(1)};
    trust_from(&peer, &best.ap);
    magic_udp_sent(p, &best, 100, ENETUNREACH);
    magic_udp_sent(p, &best, 100, EPERM);
    CHECK_STR(trusted(), "198.51.100.1:41641");
    magic_udp_sent(p, &best, 100, EHOSTUNREACH);
    CHECK(!*trusted());
}

/* `tailscale ping --size=size` to the peer: how many pings it sent. */
static size_t ping_sized(int size)
{
    disco_send_count = 0;
    magic_ping(&peer.node, size, on_pong, NULL);
    return pings();
}
static char last_log[LOG_LINE_MAX];
static void keep_log(const char *line, size_t n)
{
    memcpy(last_log, line, n);
    last_log[n] = 0;
}
/* addrForPingSizeLocked: a sized ping goes to the trusted best path alone when the path's MTU
 * carries it. An unpadded pong vouches for the safe wire MTU (pingSizeToPktLen), a padded one
 * for its own size, and a pong to an untrusted best replaces the MTU (setBestAddrLocked). A
 * padded pong that raises the best path's MTU makes it a better address (betterAddr), logged. */
static void test_ping_size_trust(void)
{
    fresh(2, 1);
    const struct netaddr first = ep_addr(1);
    trust_from(&peer, &first);
    CHECK(ping_sized(TAILCFG_SAFE_WIRE_MTU - 28) == 1);
    CHECK(ping_sized(TAILCFG_SAFE_WIRE_MTU - 27) > 1);
    const struct disco_msg pong = disco_peer_pong(&ping_to(&first)->m, &first);
    log_printf_tap(keep_log);
    disco_from(&(struct magic_src){first, NULL, 0}, &pong);
    log_printf_tap(NULL);
    CHECK(strstr(last_log, " now using 198.51.100.1:41641 mtu=1361 tx="));
    CHECK(ping_sized(TAILCFG_SAFE_WIRE_MTU - 27) == 1);
    /* A new disco key keeps the best path and its MTU, untrusted. */
    disco_peer_new_disco(&peer);
    apply(2, 1);
    trust_from(&peer, &first);
    CHECK(ping_sized(TAILCFG_SAFE_WIRE_MTU - 27) > 1);
}

/* The DERP region `tailscale ping` sends to: the peer's home, else where it last wrote from. */
static uint16_t cli_ping_region(void)
{
    disco_send_count = 0;
    magic_ping(&peer.node, 0, on_pong, NULL);
    for (size_t i = 0; i < disco_send_count; i++)
        if (disco_send_log[i].m.type == DISCO_PING && magic_is_derp(&disco_send_log[i].to.ap))
            return disco_send_log[i].to.ap.port;
    return 0;
}
static void test_cli_ping_region(void)
{
    apply(0, 2);
    magic_derp_route_learn(&peer.node, 5);
    CHECK(cli_ping_region() == 2);
    apply(0, 0);
    CHECK(cli_ping_region() == 5);
}

/* changedActiveDiscoLocked: a new disco key keeps the path and its candidates, and forgets
 * the trust, the session activity, the pings in flight and when each candidate was last
 * pinged; it seals under the new key. Data still goes to the old best path (unit_magic_udp). */
static void test_disco_change(void)
{
    fresh(2, 1);
    struct path *p = magic_path_get(&peer.node);
    struct netaddr learned = {.family = AF_INET, .ip = {203, 0, 113, 7}, .port = 7};
    ping_from(&(struct magic_src){.addr = learned});
    const struct netaddr first = ep_addr(1);
    trust_from(&peer, &first);
    disco_send_count = 0;
    magic_send_pings(p, loop_now(), 0);
    CHECK(pings() == 3);
    magic_send_pings(p, loop_now(), 0);
    CHECK(pings() == 3);
    magic_ping(&peer.node, 0, on_pong, NULL);
    const struct disco_msg in_flight = disco_send_log[disco_send_count - 1].m;
    CHECK(magic_peer_active(&peer.node));

    const struct disco_peer old = peer;
    disco_peer_new_disco(&peer);
    apply(2, 1);
    CHECK(magic_path_find(&peer.node) == p && magic_ep_find(p, &learned));
    CHECK(!magic_peer_active(&peer.node));
    disco_send_count = 0;
    magic_send_pings(p, loop_now(), 0);
    CHECK(pings() == 3 && sealed_for(&peer) && !sealed_for(&old));
    unsigned before = answered;
    const struct disco_msg late = disco_peer_pong(&in_flight, &first);
    disco_from(&(struct magic_src){.addr = first}, &late);
    CHECK(answered == before);
    magic_ping(&peer.node, 0, NULL, NULL);
    CHECK(!*trusted());
}

static size_t pongs(void)
{
    size_t n = 0;
    for (size_t i = 0; i < disco_send_count; i++)
        n += disco_send_log[i].m.type == DISCO_PONG;
    return n;
}
/* The netmap with control sending key's disco key for the peer. */
static void apply_control(const struct disco_peer *key)
{
    const struct disco_peer current = peer;
    peer = *key;
    apply(1, 1);
    peer = current;
}
/* HandleDiscoKeyAdvertisement: the peer restarted with a new key, which control has not
 * sent. Its advertisement opens the peer's disco to us and resets the path's trust; the
 * same key again changes nothing. updateFromNode keeps the advertised key in use when
 * control catches up, and when control sends yet another one, until a message under that
 * one arrives (checkAndUpdateDiscoKey); control's next key then replaces it, and a message
 * under the other key switches back. */
static void test_tsmp_disco_key(void)
{
    const struct magic_src derp = {.addr = magic_derp_addr(1), .derp_node = &peer.node};
    const struct magic_src udp = {.addr = ep_addr(1)};
    fresh(1, 1);
    const struct disco_peer old = peer;
    disco_peer_new_disco(&peer);
    const struct disco_peer advertised = peer;
    disco_send_count = 0;
    ping_from(&derp);
    CHECK(pongs() == 0);
    trust_from(&old, &udp.addr);
    magic_tsmp_disco_key(&peer.node, &advertised.disco);
    CHECK(!*trusted() && active_key(&advertised));
    ping_from(&derp);
    ping_from(&udp);
    CHECK(pongs() == 2);
    trust_from(&advertised, &udp.addr);
    magic_tsmp_disco_key(&peer.node, &advertised.disco);
    apply_control(&old);
    CHECK(*trusted() && active_key(&advertised));
    apply_control(&advertised);
    CHECK(!*trusted() && active_key(&advertised));
    disco_peer_new_disco(&peer);
    apply(1, 1);
    CHECK(active_key(&advertised));
    ping_from(&derp);
    CHECK(pongs() == 3 && active_key(&peer));
    disco_peer_new_disco(&peer);
    apply(1, 1);
    CHECK(active_key(&peer));
    peer = advertised;
    ping_from(&udp);
    CHECK(pongs() == 4 && active_key(&advertised));
}
/* handlePingLocked: over DERP, only a node in the netmap gets a pong, even one
 * holding a peer's disco key. */
static void test_derp_ping_source(void)
{
    apply(0, 1);
    struct node_public stranger;
    random_bytes(stranger.b, sizeof stranger.b);
    disco_send_count = 0;
    ping_from(&(struct magic_src){.addr = magic_derp_addr(1), .derp_node = &stranger});
    CHECK(pongs() == 0);
    ping_from(&(struct magic_src){.addr = magic_derp_addr(1), .derp_node = &peer.node});
    CHECK(pongs() == 1 && disco_send_log[disco_send_count - 1].via_derp &&
          key_node_equal(&disco_send_log[disco_send_count - 1].derp_node, &peer.node));
}

static void test_component_logs_ping(void)
{
    fresh(1, 1);
    struct disco_msg ping = disco_peer_ping(&peer);
    memcpy(ping.txid, "abcdef", 6);
    ping.padding = 12;

    char self[KEY_DISCO_SHORT_MAX], sender[KEY_DISCO_SHORT_MAX], node[KEY_NODE_SHORT_MAX];
    char want[256];
    key_disco_short(self, magic_disco_public());
    key_disco_short(sender, &peer.disco);
    key_node_short(node, &peer.node);
    fmt(want, sizeof want,
        "[v1] magicsock: disco: %s<-%s ([%s], 198.51.100.4:41641)  got ping "
        "tx=616263646566 padding=12\n",
        self, sender, node);

    magic_debug_set_logging(1);
    log_printf_tap(keep_log);
    disco_from(&(struct magic_src){.addr = ep_addr(4)}, &ping);
    log_printf_tap(NULL);
    magic_debug_set_logging(0);
    CHECK_STR(last_log, want);
}

int main(void)
{
    CHECK(!setenv("TS_DISABLE_PORTMAPPER", "1", 1));
    static const struct magic_cb cb = {.recv = recv_packet};
    CHECK(!loop_init());
    CHECK(!magic_init(0, &cb));
    random_bytes(self_key.b, sizeof self_key.b);
    disco_peer_new(&peer);
    test_endpoint_cap();
    test_full_ping_round();
    test_send_errors();
    test_ping_size_trust();
    test_cli_ping_region();
    test_disco_change();
    test_tsmp_disco_key();
    test_derp_ping_source();
    test_pmtu_probes();
    if (UTS_HAS_DEBUG)
        test_component_logs_ping();
    magic_close();
    fd_printf(1, "size struct ep: %zu bytes\n", sizeof(struct ep));
    fd_printf(1, "size struct ping: %zu bytes\n", sizeof(struct ping));
    fd_printf(1, "size struct path: %zu bytes\n", sizeof(struct path));
    return 0;
}
