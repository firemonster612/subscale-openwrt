/* Large app connector route maps use the C2N wire format. */
#include "../ipn/appc_fixture.h"
#include "../netmap/netmap_fixture.h"
#include "base/bytes.h"
#include "base/loop.h"
#include "ipn/ipn.h"
#include "localapi/localapi.h"

static void large_c2n_reply(void)
{
    CHECK(!ipn_init("mem:", 0, NULL));
    appc_fixture_enable();
    static const char policy[] =
        "{\"Node\":{\"ID\":1,\"CapMap\":{\"tailscale.com/app-connectors\":["
        "{\"connectors\":[\"*\"],\"domains\":[\"bulk.test\"],"
        "\"routes\":[\"2001:db8:1234:5678::/64\"]}]}}}";
    static struct netmap map;
    static uint8_t arena[16384];
    netmap_fixture(&map, arena, sizeof arena, policy, sizeof policy - 1);
    ipn_appc_reconfig(&map);
    struct netaddr addr;
    CHECK(!netaddr_parse(&addr, "2001:db8:1234:5678:abcd:1234:5678:0000"));
    for (unsigned i = 0; i < 5400; i++) {
        put_be16(addr.ip + 14, (uint16_t)i);
        appc_fixture_observe("bulk.test", &addr);
    }
    uint8_t request[] = "GET /appconnector/routes HTTP/1.1\r\nHost: unused\r\n\r\n";
    struct ipn_c2n_reply res = localapi_c2n(request, sizeof request - 1);
    size_t len = res.len;
    const char *reply = res.body;
    static const char start[] = "HTTP/1.1 200 OK\r\nConnection: close\r\n"
                                "Content-Type: application/json\r\n\r\n";
    CHECK(reply && len > 192 * 1024 && !memcmp(reply, start, sizeof start - 1));
    static const char end[] = "\"2001:db8:1234:5678:abcd:1234:5678:1517\"]}}\n";
    CHECK(!memcmp(reply + len - (sizeof end - 1), end, sizeof end - 1));
    localapi_c2n_release();
}

int main(void)
{
    CHECK(!loop_init());
    large_c2n_reply();
    return 0;
}
