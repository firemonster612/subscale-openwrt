/* Replay the reviewer's return-flow proof through a real profile switch. */
#include "../netmap/netmap_fixture.h"
#include "../support/wrap.h"
#include "base/bytes.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "crypto/crypto.h"
#include "engine/engine.h"
#include "engine/engine_internal.h"
#include "engine_fixture.h"
#include "filter/filter.h"
#include "ipn/ipn.h"
#include <string.h>

static struct filter *active_filter;
static struct netmap maps[2];
static uint8_t arenas[2][16384];
void __real_filter_init(struct filter *, const struct filter_config *);
void __wrap_filter_init(struct filter *f, const struct filter_config *config)
{
    __real_filter_init(f, config);
    active_filter = f;
}
WRAP_STUB(filter_init);
static void map(unsigned i, const struct node_private *priv, const struct node_public *peer)
{
    char h[73], ph[73], wire[768];
    struct node_public pub;
    engine_fixture_node_key(priv, &pub, h);
    key_node_text(ph, peer);
    netmap_init(&maps[i], arenas[i], sizeof arenas[i]);
    size_t n = fmt(wire, sizeof wire,
                   "{\"Node\":{\"ID\":1,\"Key\":\"%s\",\"Addresses\":[\"100.64.0.1/32\"]},"
                   "\"Peers\":[{\"ID\":2,\"Key\":\"%s\",\"HomeDERP\":1,\"Addresses\":["
                   "\"100.64.0.2/32\"],"
                   "\"AllowedIPs\":[\"100.64.0.2/32\"]}],\"PacketFilter\":[]}",
                   h, ph);
    netmap_apply(&maps[i], wire, n);
}
int main(void)
{
    struct node_private ak = {{8}}, bk = {{16}}, pk = {{24}};
    struct node_public pub;
    struct ipn_prefs p = {0};
    engine_fixture_init(NULL);
    CHECK(!ipn_init("mem:", 0, NULL));
    const char index[] = "{\"bbbb\":{\"Key\":\"profile-bbbb\"}}";
    CHECK(!ipn_store_put("_profiles", index, sizeof index - 1));
    key_node_public(&pub, &pk);
    map(0, &ak, &pub);
    map(1, &bk, &pub);
    engine_reconfig(&maps[0], &ak, &p);
    struct packet incoming = {.n = 28, .proto = PROTO_UDP};
    CHECK(!netaddr_parse(&incoming.src, "100.64.0.2"));
    CHECK(!netaddr_parse(&incoming.dst, "100.64.0.1"));
    incoming.src.port = 2345;
    incoming.dst.port = 1234;
    CHECK(filter_check_in(active_filter, &incoming) == FILTER_DROP);
    uint8_t udp[8] = {0};
    put_be16(udp, 1234);
    put_be16(udp + 2, 2345);
    put_be16(udp + 4, 8);
    size_t n = engine_build_ip(&(struct engine_ip){.family = incoming.dst.family,
                                                   .src = incoming.dst.ip,
                                                   .dst = incoming.src.ip,
                                                   .proto = PROTO_UDP},
                               udp, sizeof udp);
    engine_send_ip(&pub, n);
    CHECK(filter_check_in(active_filter, &incoming) == FILTER_ACCEPT);
    /* Ordinary map refreshes preserve established return flows. */
    engine_reconfig(&maps[0], &ak, &p);
    CHECK(filter_check_in(active_filter, &incoming) == FILTER_ACCEPT);
    CHECK(!ipn_switch_profile("bbbb"));
    CHECK(!engine_running_map());
    CHECK(!engine_route_peer(&incoming.src));
    engine_reconfig(&maps[1], &bk, &p);
    CHECK(filter_check_in(active_filter, &incoming) == FILTER_DROP);
    ipn_shutdown();
    engine_close();
    return 0;
}
