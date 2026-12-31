/* A full assignment table gives up its least recently used entry, so new app names resolve. */
#include "../netmap/netmap_fixture.h"
#include "../support/check.h"
#include "base/bytes.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/loop.h"
#include "conn25/conn25.h"
#include <stdint.h>
#include <string.h>

enum {
    DNS_HEADER = 12,
    RCODE_MASK = 0xf,
    TTL = 86400
};
static struct netmap map;
static unsigned char arena[32 * 1024];

/* Wait out the millisecond so each query has its own last-use time. */
static void next_millisecond(void)
{
    uint64_t now = loop_now();
    while (loop_now() == now) {
    }
}
/* Resolve n<i>.example.com to 192.0.2.<i>; returns the magic address. */
static uint32_t query(unsigned i)
{
    uint8_t b[64] = {0, 1, 0x81, 0x80, 0, 1, 0, 1};
    size_t n = DNS_HEADER;
    n += (size_t)fmt((char *)b + n + 1, sizeof b - n - 1, "n%u", i) + 1;
    b[DNS_HEADER] = (uint8_t)(n - DNS_HEADER - 1);
    static const char rest[] = "\7example\3com\0\0\1\0\1\300\14\0\1\0\1";
    memcpy(b + n, rest, sizeof rest - 1);
    n += sizeof rest - 1;
    put_be32(b + n, TTL);
    put_be16(b + n + 4, 4);
    memcpy(b + n + 6, (const uint8_t[]){192, 0, 2, (uint8_t)i}, 4);
    n += 10;
    next_millisecond();
    const uint8_t *out = conn25_dns_rewrite(b, &n);
    CHECK(out != b);
    CHECK(!(be16(out + 2) & RCODE_MASK) && be16(out + 6) == 1);
    return be32(out + n - 4);
}
int main(void)
{
    CHECK(!loop_init());
    netmap_init(&map, arena, sizeof arena);
    netmap_apply(&map,
                 LIT("{\"Node\":{\"ID\":1,\"CapMap\":{"
                     "\"tailscale.com/app-connectors-experimental\":["
                     "{\"name\":\"app\",\"domains\":[\"*.example.com\"]}],"
                     "\"tailscale.com/app-connectors-experimental-ippools\":[{"
                     "\"v4MagicIPPool\":[\"100.80.0.0-100.80.0.255\"],"
                     "\"v4TransitIPPool\":[\"169.254.0.0-169.254.0.255\"]}]}}}"));
    conn25_reconfig(&map);
    uint32_t magic[CONN25_MAPPING_MAX];
    for (unsigned i = 0; i < CONN25_MAPPING_MAX; i++)
        magic[i] = query(i);
    CHECK(query(0) == magic[0]);
    /* The table is full: n1, used least recently, makes room for a new name. */
    (void)query(CONN25_MAPPING_MAX);
    CHECK(query(0) == magic[0]);
    CHECK(query(2) == magic[2]);
    CHECK(query(1) != magic[1]);
    conn25_reset();
    return 0;
}
