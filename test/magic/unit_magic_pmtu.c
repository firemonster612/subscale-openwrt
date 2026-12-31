/* One IPv4 discovery round on a 1500-byte link, with a fixed clock and exact metrics. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/clock.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "disco_peer_fixture.h"
#include "disco_send_fixture.h"
#include "magic/magicsock.h"
#include "metrics/metrics.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void set_peer(const struct disco_peer *peer)
{
    static struct netmap nm;
    static uint8_t arena[4096];
    const struct node_private self = {.b = {1}};
    char self_key[73], node_key[73], disco_key[74], json[512];
    fmt_key(self_key, "nodekey:", self.b);
    fmt_key(node_key, "nodekey:", peer->node.b);
    key_disco_text(disco_key, &peer->disco);
    size_t n = fmt(json, sizeof json,
                   "{\"Node\":{\"ID\":1,\"Key\":\"%s\"},"
                   "\"Peers\":[{\"ID\":2,\"Key\":\"%s\",\"DiscoKey\":\"%s\","
                   "\"Addresses\":[\"100.64.0.2/32\"],\"Endpoints\":[\"198.51.100.1:41641\"]}]}",
                   self_key, node_key, disco_key);
    netmap_fixture(&nm, arena, sizeof arena, json, n);
    magic_set_config(&self, &nm);
}

int main(void)
{
    CHECK(!setenv("TS_DISABLE_PORTMAPPER", "1", 1));
    CHECK(!setenv("TS_DEBUG_ENABLE_PMTUD", "true", 1));
    static const struct magic_cb cb = {0};
    CHECK(!loop_init());
    CHECK(!magic_init(0, &cb));
    struct disco_peer peer;
    disco_peer_new(&peer);
    set_peer(&peer);
    disco_send_max_ping_size = 1472; /* 1500 less IPv4 and UDP headers */

    magic_ping(&peer.node, 0, NULL, NULL);
    CHECK(disco_send_count == 4);
    test_clock_skip(10);
    for (size_t i = 0; i < disco_send_count; i++) {
        const struct disco_send_entry *sent = &disco_send_log[i];
        const struct magic_src src = {.addr = sent->to.ap};
        const struct disco_msg pong = disco_peer_pong(&sent->m, &src.addr);
        uint8_t pkt[128];
        size_t n = disco_peer_seal(&peer, &pong, pkt, sizeof pkt);
        CHECK(magic_disco_input(&src, pkt, n));
    }

    static char text[32768];
    size_t n = metrics_client(text, sizeof text);
    CHECK(n < sizeof text);
    text[n] = 0;
    CHECK(strstr(text, "\nmagicsock_disco_sent_peer_mtu_probes 4\n"));
    CHECK(strstr(text, "\nmagicsock_disco_sent_peer_mtu_probe_bytes 5540\n"));
    CHECK(strstr(text, "\nmagicsock_max_peer_mtu_probed 1500\n"));
    CHECK(strstr(text, "\nmagicsock_recv_disco_peer_mtu_probes_by_mtu_1280 1\n"));
    CHECK(strstr(text, "\nmagicsock_recv_disco_peer_mtu_probes_by_mtu_1360 1\n"));
    CHECK(strstr(text, "\nmagicsock_recv_disco_peer_mtu_probes_by_mtu_1400 1\n"));
    CHECK(strstr(text, "\nmagicsock_recv_disco_peer_mtu_probes_by_mtu_1500 1\n"));
    magic_close();
    return 0;
}
