/* Audit windows only expose metadata for flows they accepted. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/wrap.h"
#include "base/loop.h"
#include "logtail/logtail.h"
#include "netlog/netlog.h"
#include "netlog/netlog_record.h"
#include "proto/packet.h"
#include "tailcfg/tailcfg.h"
#include <stdlib.h>
#include <string.h>

static struct netmap map;
static uint8_t arena[8192];
static unsigned seen;
static const uint8_t *held;
static size_t held_len;
static logtail_audit_done_fn *held_done;
static int holding, subnet_routed;

int __wrap_logtail_audit_post(const char *path, uint8_t *data, size_t *len, size_t *orig_len,
                              logtail_audit_done_fn *done)
{
    (void)path;
    (void)orig_len;
    if (holding) {
        held = data;
        held_len = *len;
        held_done = done;
        loop_stop();
    } else
        done(200, 0, NULL);
    return 0;
}
WRAP_STUB(logtail_audit_post);

static void configure_audit(void)
{
    static const char json[] =
        "{\"Node\":{\"ID\":1,\"StableID\":\"self\",\"Addresses\":[\"100.64.0.1/32\"],"
        "\"DataPlaneAuditLogID\":"
        "\"0101010101010101010101010101010101010101010101010101010101010101\","
        "\"CapMap\":{\"" TAILCFG_CAP_DATA_PLANE_AUDIT_LOGS "\":null}},"
        "\"DomainDataPlaneAuditLogID\":"
        "\"0202020202020202020202020202020202020202020202020202020202020202\","
        "\"Peers\":[{\"ID\":2,\"StableID\":\"first-peer\",\"Addresses\":[\"100.64.0.2/32\"]},"
        "{\"ID\":3,\"StableID\":\"late-peer\",\"Addresses\":[\"100.64.0.3/32\"]}]}";
    netmap_fixture(&map, arena, sizeof arena, json, sizeof json - 1);
}

static int subnet(const struct netaddr *addr)
{
    (void)addr;
    return subnet_routed;
}

static void check_capacity(void *ctx, const char *entry, size_t len)
{
    (void)ctx;
    const char late[] = "\"nodeId\":\"late-peer\"";
    CHECK_INT(memmem(entry, len, late, sizeof late - 1) != NULL, seen != 0);
    seen++;
}

static void capacity(void)
{
    netlog_configure(&map, subnet);
    CHECK(netlog_active());
    CHECK(!logtail_watch(check_capacity, NULL));
    struct packet p = {.n = 40, .proto = PROTO_TCP};
    CHECK(!netaddr_parse_port(&p.src, "100.64.0.1:1"));
    CHECK(!netaddr_parse_port(&p.dst, "100.64.0.2:80"));
    for (unsigned i = 0; i < NETLOG_FLOWS; i++, p.src.port++)
        netlog_virtual(&p, 0);
    p.dst.ip[3] = 3;
    netlog_virtual(&p, 0);
    CHECK_INT(seen, 1);
    netlog_stop();
    CHECK_INT(seen, 2);
    logtail_unwatch(NULL);
}

static void stalled_upload(void)
{
    holding = 1;
    (void)loop_run();
    CHECK(held && held_len);
    netlog_configure(&map, subnet);
    CHECK(!logtail_watch(check_capacity, NULL));
    struct packet p = {.n = 40, .proto = PROTO_TCP};
    CHECK(!netaddr_parse_port(&p.src, "100.64.0.1:1"));
    CHECK(!netaddr_parse_port(&p.dst, "100.64.0.3:80"));
    netlog_virtual(&p, 0);
    netlog_stop();
    CHECK_INT(seen, 3);
    CHECK(!memmem(held, held_len, "late-peer", sizeof "late-peer" - 1));
    CHECK(memmem(held, held_len, "first-peer", sizeof "first-peer" - 1));
    logtail_unwatch(NULL);

    holding = 0;
    held_done(200, 0, NULL);
    netlog_shutdown();
}

static void check_classification(void *ctx, const char *entry, size_t len)
{
    (void)ctx;
    const char subnet[] =
        "\"subnetTraffic\":[{\"proto\":6,\"src\":\"100.64.0.1:1\","
        "\"dst\":\"192.0.2.3:80\",\"txPkts\":1,\"txBytes\":40,\"rxPkts\":1,\"rxBytes\":40}]";
    CHECK(memmem(entry, len, subnet, sizeof subnet - 1));
    const char exit[] = "\"exitTraffic\":[{\"src\":\"100.64.0.1:0\",\"txPkts\":2,\"txBytes\":80}]";
    CHECK(memmem(entry, len, exit, sizeof exit - 1));
}

static void classification(void)
{
    netlog_configure(&map, subnet);
    CHECK(!logtail_watch(check_classification, NULL));
    struct packet p = {.n = 40, .proto = PROTO_TCP};
    CHECK(!netaddr_parse_port(&p.src, "100.64.0.1:1"));
    CHECK(!netaddr_parse_port(&p.dst, "192.0.2.3:80"));
    subnet_routed = 1;
    netlog_virtual(&p, 0);
    subnet_routed = 0;
    netlog_virtual(&(struct packet){.src = p.dst, .dst = p.src, .n = 40, .proto = PROTO_TCP}, 1);
    p.dst.ip[3] = 4;
    netlog_virtual(&p, 0);
    p.dst.ip[3] = 5;
    netlog_virtual(&p, 0);
    netlog_stop();
    logtail_unwatch(NULL);
    netlog_shutdown();
}

int main(void)
{
    CHECK(!loop_init());
    CHECK(!setenv("TS_NO_LOGS_NO_SUPPORT", "false", 1));
    configure_audit();
    capacity();
    stalled_upload();
    classification();
    return 0;
}
