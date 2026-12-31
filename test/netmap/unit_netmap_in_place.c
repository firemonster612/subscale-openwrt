/* Per-peer responses applied to the published bank give the same map as the compacting copy,
 * leave it untouched when they fail, and stop growing it once garbage reaches the bound. */
#include "base/fmt.h"
#include "netmap/netmap.h"
#include "netmap/netmap_internal.h"
#include "netmap/netmap_json.h"
#include "netmap_fixture.h"
#include "proto/json_write.h"
#include <string.h>

static uint8_t arenas[2][512 * 1024];
static struct netmap maps[2];

/* Self, peers and users as JSON. */
static size_t dump(const struct netmap *m, char *out, size_t cap)
{
    struct json_w w;
    json_w_init(&w, out, cap);
    const struct nm_state *s = netmap_state(m);
    json_arr(&w);
    netmap_json_node(&w, m, netmap_at(m, s->self));
    for (const struct nm_node *n = netmap_first(m, s->peers); n; n = netmap_next(m, n))
        netmap_json_node(&w, m, n);
    for (const struct nm_user *u = netmap_first(m, s->users); u; u = netmap_next(m, u))
        netmap_json_user(&w, m, u);
    json_arr_end(&w);
    CHECK(!w.overflow);
    return w.len;
}
static void same(void)
{
    static char a[262144], b[262144];
    size_t n = dump(&maps[0], a, sizeof a);
    CHECK(n == dump(&maps[1], b, sizeof b) && !memcmp(a, b, n));
}
/* maps[0] takes json in place; maps[1] also gets an unchanged Domain, which copies. */
static void apply(const char *json)
{
    char copied[1024];
    size_t n = strlen(json);
    CHECK(n > 2 && json[n - 1] == '}');
    fmt(copied, sizeof copied, "%.*s,\"Domain\":\"example.com\"}", (int)(n - 1), json);
    uint32_t used = maps[0].bank_used[maps[0].published];
    netmap_apply(&maps[0], json, n);
    netmap_apply(&maps[1], copied, strlen(copied));
    CHECK(maps[0].bank_used[maps[0].published] > used); /* grew in place: no copy */
    same();
}

static void control_clock(void)
{
    struct netmap *m = &maps[0];
    static const char patch[] = "{\"ControlTime\":\"2020-08-03T00:00:00.2Z\",\"PeersChangedPatch\":"
                                "[{\"NodeID\":2,\"Online\":true}]}";
    nm_off root = m->bank_used[m->published];
    apply(patch);
    struct gotime time;
    static const char sent[] = "2020-08-03T00:00:00.2Z";
    CHECK(!gotime_parse(&time, sent, sizeof sent - 1));
    const struct nm_response *r = netmap_at_off(m, root);
    CHECK(r->control_time.sec == time.sec && r->control_time.nsec == time.nsec &&
          r->control_time.present == time.present && r->control_time.offset == time.offset);
    CHECK(r->patches.nonnil && !r->peers.nonnil && !r->changed.nonnil && !r->removed.nonnil &&
          !r->seen.nonnil && !r->online.nonnil && !r->users.nonnil && !r->filter.nonnil &&
          !r->filters.nonnil && !r->domain.len && !r->client_version.len && !r->ssh_policy.len &&
          !r->keepalive && !r->ssh_policy_set && !r->ssh_policy_invalid &&
          !r->debug_collect_services);
    CHECK(m->control_time.sec == time.sec && m->control_time.nsec == time.nsec);
    apply("{\"PeersChangedPatch\":[{\"NodeID\":2,\"Online\":true}]}");
    CHECK(m->control_time.sec == time.sec && m->control_time.nsec == time.nsec);
}

static int hide_offline_peer(const struct netmap *m, uint8_t drop[NETMAP_FILTER_MAX / 8])
{
    const struct nm_node *first = netmap_first(m, netmap_state(m)->peers);
    CHECK(first && first->id == 2);
    if (first->online != NETMAP_ONLINE)
        drop[0] |= 1;
    return 0;
}

static void filter_visibility(void)
{
    struct netmap *m = &maps[0];
    struct netaddr addr = {.family = AF_INET, .ip = {100, 64, 0, 2}};
    netmap_set_filter(m, hide_offline_peer);
    netmap_refilter(m);
    CHECK(netmap_source_node(m, &addr));
    unsigned bank = m->published;
    static const char offline[] = "{\"OnlineChange\":{\"2\":false}}";
    netmap_apply(m, offline, sizeof offline - 1);
    CHECK(m->published == bank);
    CHECK(!netmap_source_node(m, &addr));
    static const char online[] = "{\"OnlineChange\":{\"2\":true}}";
    netmap_apply(m, online, sizeof online - 1);
    CHECK(m->published == bank);
    const struct nm_node *n = netmap_source_node(m, &addr);
    CHECK(n && n->id == 2);
    netmap_set_filter(m, NULL);
}

int main(void)
{
    static const char head[] =
        "{\"Node\":{\"ID\":1,\"Name\":\"self.example.com.\"},\"Domain\":\"example.com\","
        "\"ControlTime\":\"2020-08-02T00:00:00Z\",\"Peers\":["
        "{\"ID\":2,\"Key\":\"nodekey:"
        "0000000000000000000000000000000000000000000000000000000000000002\","
        "\"Endpoints\":[\"192.0.2.2:1\"],\"Addresses\":[\"100.64.0.2/32\"],\"Online\":true},"
        "{\"ID\":3,\"Addresses\":[\"100.64.0.3/32\"],\"HomeDERP\":1},{\"ID\":4,\"User\":7}";
    static const char tail[] = "],\"UserProfiles\":[{\"ID\":7,\"LoginName\":\"seven\"}]}";
    /* Enough peers that the garbage of a few responses stays under a 32nd of the bank. */
    for (int i = 0; i < 2; i++) {
        netmap_init(&maps[i], arenas[i], sizeof arenas[i]);
        CHECK(!netmap_feed(&maps[i], (const uint8_t *)head, sizeof head - 1));
        for (unsigned id = 100; id < 600; id++) {
            char peer[96];
            size_t n =
                fmt(peer, sizeof peer, ",{\"ID\":%u,\"Name\":\"filler-%u.example.com.\"}", id, id);
            CHECK(!netmap_feed(&maps[i], (const uint8_t *)peer, n));
        }
        netmap_apply(&maps[i], tail, sizeof tail - 1);
    }
    same();
    filter_visibility();
    control_clock();

    apply("{\"OnlineChange\":{\"2\":false},\"PeerSeenChange\":{\"3\":true}}");
    apply("{\"PeersChangedPatch\":[{\"NodeID\":2,\"Endpoints\":[\"192.0.2.9:9\"],"
          "\"DERPRegion\":4},{\"NodeID\":3,\"Online\":true}]}");
    apply("{\"PeersChanged\":[{\"ID\":5,\"Name\":\"new.example.com.\",\"User\":8,"
          "\"Addresses\":[\"100.64.0.5/32\"],\"AllowedIPs\":[\"100.64.0.2/32\"]}],"
          "\"UserProfiles\":[{\"ID\":8,\"LoginName\":\"e\"}]}");
    apply("{\"PeersRemoved\":[3],\"PeersChanged\":[{\"ID\":4,\"User\":7,\"Name\":\"renamed.\"}]}");
    apply("{\"PeersChanged\":[{\"ID\":2,\"Key\":\"nodekey:"
          "0000000000000000000000000000000000000000000000000000000000000002\","
          "\"Endpoints\":[\"192.0.2.9:9\"],\"Addresses\":[\"100.64.0.2/32\"],\"HomeDERP\":4,"
          "\"Online\":true}]}");
    struct netaddr five = {.family = AF_INET, .ip = {100, 64, 0, 5}};
    const struct nm_node *n = netmap_source_node(&maps[0], &five);
    CHECK(n && n->id == 5);
    const struct nm_node *first = netmap_first(&maps[0], netmap_state(&maps[0])->peers);
    CHECK(first && first->id == 2 && first->addresses.first.off == n->allowed_ips.first.off);

    /* A response that fails changes nothing, though it would have applied in place. */
    static char before[262144], after[262144];
    size_t len = dump(&maps[0], before, sizeof before);
    CHECK(!netmap_feed(&maps[0], (const uint8_t *)"{\"PeersRemoved\":[2],\"OnlineChange\":{", 36));
    CHECK(netmap_end(&maps[0]) < 0);
    CHECK(dump(&maps[0], after, sizeof after) == len && !memcmp(before, after, len));

    /* Garbage is bounded: the bank stops growing and copies again. */
    unsigned active = maps[0].published;
    uint32_t grown = 0;
    for (int i = 0; i < 1000 && maps[0].published == active; i++) {
        grown = maps[0].bank_used[active];
        netmap_apply(&maps[0], "{\"OnlineChange\":{\"2\":true}}", 27);
    }
    CHECK(maps[0].published != active &&
          maps[0].bank_used[maps[0].published] == maps[0].compacted_used);
    CHECK(maps[0].compacted_used < grown);
    return 0;
}
