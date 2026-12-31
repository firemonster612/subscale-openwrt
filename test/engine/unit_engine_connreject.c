/* The pending-open table preserves the oldest flows when it fills. */
#include "../netmap/netmap_fixture.h"
#include "../support/wrap.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "engine/engine.h"
#include "engine/engine_connreject.h"
#include "proto/json_write.h"
#include "proto/packet.h"
#include <string.h>

static struct loop_timer *scheduled;
static uint64_t now = 1000;

uint64_t __wrap_loop_now(void)
{
    return now;
}
WRAP_STUB(loop_now);

void __wrap_loop_timer_set(struct loop_timer *timer, uint64_t delay)
{
    timer->when = now + delay;
    scheduled = timer;
}
WRAP_STUB(loop_timer_set);

static void enable_rejects(void)
{
    static const char control[] =
        "{\"Node\":{\"ID\":1,\"Key\":\"nodekey:"
        "0100000000000000000000000000000000000000000000000000000000000000\","
        "\"Addresses\":[\"100.64.0.1/32\"],\"CapMap\":{\"debug-conn-reject\":null}}}";
    static struct netmap nm;
    static uint8_t arena[8192];
    netmap_fixture(&nm, arena, sizeof arena, control, strlen(control));
    engine_connreject_configure(&nm);
}

int main(void)
{
    enable_rejects();
    struct packet syn = {.flags = PACKET_TCP_FLAG_SYN, .proto = PROTO_TCP};
    CHECK(!netaddr_parse(&syn.src, "100.64.0.1"));
    CHECK(!netaddr_parse(&syn.dst, "100.64.0.2"));
    syn.dst.port = 443;
    syn.src.port = 2000;
    engine_connreject_syn(&syn);
    syn.dst.ip[3] = 3;
    for (uint16_t port = 2001; port < 3024; port++) {
        syn.src.port = port;
        engine_connreject_syn(&syn);
    }
    syn.dst.ip[3] = 4;
    engine_connreject_syn(&syn);
    CHECK(scheduled);
    now = scheduled->when;
    scheduled->cb(scheduled);
    char snapshot[2048];
    struct json_w w;
    json_w_init(&w, snapshot, sizeof snapshot - 1);
    engine_connreject_json(&w);
    CHECK(!w.overflow);
    snapshot[w.len] = 0;
    CHECK(strstr(snapshot, "\"Dst\":\"100.64.0.2:443\""));
    CHECK(strstr(snapshot, "\"Count\":1023,"));
    CHECK(!strstr(snapshot, "\"Dst\":\"100.64.0.4:443\""));
    return 0;
}
