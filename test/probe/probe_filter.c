/* Compare packet sequences against the pinned Go filter, including map updates. */
#include "../filter/filter_jail_fixture.h"
#include "base/bytes.h"
#include "netmap/netmap_policy.h"
#include "probe.h"
#include <string.h>

static uint8_t memory[262144], verdicts[4096];
static struct netmap map;
static struct filter_state state;
static int has_cap(const struct netmap *m, const struct netaddr *src, const char *cap)
{
    (void)m;
    unsigned last = src->family == AF_INET ? 3 : 15;
    return !(src->ip[last] & 1) && !strcmp(cap, "test:allow");
}
void probe_filter_verdict(const struct probe_req *r)
{
    size_t nmap, nlocal, npackets, ncaps;
    const uint8_t *maps = probe_field(r, "hex", &nmap);
    const uint8_t *locals = probe_field(r, "local", &nlocal);
    const uint8_t *packets = probe_field(r, "packets", &npackets);
    const uint8_t *caps = probe_field(r, "caps", &ncaps);
    struct netprefix local[32];
    struct filter f;
    if (!maps || nlocal % 18 || nlocal / 18 > 32) {
        probe_err("invalid");
        return;
    }
    memset(local, 0, sizeof local);
    for (size_t i = 0; i < nlocal / 18; i++) {
        local[i].family = locals[i * 18] == 4 ? AF_INET : AF_INET6;
        local[i].bits = locals[i * 18 + 1];
        memcpy(local[i].ip, locals + i * 18 + 2, 16);
    }
    netmap_init(&map, memory, sizeof memory);
    netmap_reset(&map);
    filter_state_init(&state);
    /* A packet record with direction=2 commits the next length-prefixed
     * MapResponse, keeping the flow state. The initial map precedes packets. */
    size_t out = 0;
    int initial = 1;
    while (initial || npackets) {
        unsigned direction = 2;
        if (!initial)
            direction = *packets++, npackets--;
        if (direction == 2) {
            if (nmap < 4) {
                probe_err("invalid");
                return;
            }
            size_t len = be32(maps);
            maps += 4;
            nmap -= 4;
            if (len > nmap) {
                probe_err("invalid");
                return;
            }
            /* Token chunks are deliberately unrelated to JSON boundaries. */
            for (size_t i = 0; i < len;) {
                size_t chunk = len - i < 13 ? len - i : 13;
                int rc = netmap_feed(&map, maps + i, chunk);
                if (rc && rc != NETMAP_OVERFLOW) {
                    probe_err("invalid");
                    return;
                }
                i += chunk;
            }
            int rc = netmap_end(&map);
            if (rc < 0 && (rc != NETMAP_OVERFLOW || netmap_policy_usable(&map))) {
                probe_err("invalid");
                return;
            }
            maps += len;
            nmap -= len;
            /* Capabilities, 1: a stub by address; 2: the peers' CapMaps, as the backend. */
            unsigned mode = ncaps ? caps[0] : 0;
            filter_init(&f,
                        &(struct filter_config){.map = &map,
                                                .local = local,
                                                .nlocal = nlocal / 18,
                                                .state = &state,
                                                .peer_is_jailed = filter_jail_by_allowed_ips,
                                                .has_cap = mode == 1 ? has_cap
                                                    : mode == 2      ? netmap_source_has_cap
                                                                     : NULL});
            initial = 0;
            continue;
        }
        if (direction > 1 || npackets < 2 || out == sizeof verdicts) {
            probe_err("invalid");
            return;
        }
        size_t len = be16(packets);
        packets += 2;
        npackets -= 2;
        if (len > npackets) {
            probe_err("invalid");
            return;
        }
        struct packet q;
        (void)packet_parse(&q, packets, len);
        verdicts[out++] = direction ? filter_check_out(&f, &q) : filter_check_in(&f, &q);
        packets += len;
        npackets -= len;
    }
    if (nmap) {
        probe_err("invalid");
        return;
    }
    probe_hex(verdicts, out);
}
