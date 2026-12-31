/* Compare exit-node selection with the pinned ipnlocal function. */
#include "base/bytes.h"
#include "netmap/exit_node.h"
#include "probe.h"
#include <string.h>

static uint32_t latencies[4];
static uint32_t latency(uint16_t region)
{
    return region < 4 ? latencies[region] : 0;
}
static uint32_t first(uint32_t bound)
{
    return bound - 1;
}
void probe_exit_suggest(const struct probe_req *r)
{
    static uint8_t memory[65536];
    static struct netmap m;
    size_t len, nlat, nprev;
    const uint8_t *json = probe_field(r, "hex", &len);
    const uint8_t *lat = probe_field(r, "latency", &nlat);
    const uint8_t *prev = probe_field(r, "previous", &nprev);
    char previous[64] = {0};
    if (!json || !lat || nlat != 16 || nprev >= sizeof previous) {
        probe_err("invalid");
        return;
    }
    if (nprev)
        memcpy(previous, prev, nprev);
    for (size_t i = 0; i < 4; i++)
        latencies[i] = be32(lat + i * 4);
    netmap_init(&m, memory, sizeof memory);
    if (netmap_feed(&m, json, len) || netmap_end(&m) != 1) {
        probe_err("invalid");
        return;
    }
    struct exit_suggest s = {
        .preferred = 1, .previous = previous, .latency = latency, .random = first};
    const char *error;
    const struct nm_node *n = exit_node_suggest(&m, &s, &error);
    if (error) {
        probe_err(error);
        return;
    }
    const char *id = n ? netmap_string(&m, n->stable_id) : "";
    probe_hex((const uint8_t *)id, strlen(id));
}
