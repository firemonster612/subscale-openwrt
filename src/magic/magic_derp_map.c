/* The DERP map as magicsock reads it from the netmap, and the hashes of its definitions
 * that tell setDERPMap which regions a new map changed.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "crypto/crypto.h"
#include "magic/magic_derp_internal.h"
#include "magic/magic_internal.h"
#include "netmap/netmap.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

const struct nm_derp *magic_derp_map(void)
{
    const struct netmap *nm = magic_netmap();
    return nm ? netmap_at(nm, netmap_state(nm)->derp) : NULL;
}

static void hash_strings(crypto_blake2s_ctx *h, const struct nm_str *s, size_t n)
{
    for (size_t i = 0; i < n; i++)
        crypto_blake2s_update(h, netmap_string(magic_netmap(), s[i]), s[i].len + 1);
}
static void region_hash(const struct nm_region *g, uint8_t out[MAGIC_DERP_HASH_SIZE])
{
    const struct netmap *nm = magic_netmap();
    crypto_blake2s_ctx h;
    crypto_blake2s_init(&h, 16, NULL, 0);
    const struct nm_str strings[] = {g->code, g->name, g->latitude, g->longitude};
    hash_strings(&h, strings, 4);
    const uint8_t flags[] = {g->avoid, g->no_measure};
    crypto_blake2s_update(&h, &g->region_id, sizeof g->region_id);
    crypto_blake2s_update(&h, flags, sizeof flags);
    for (const struct nm_derp_node *n = netmap_first(nm, g->nodes); n; n = netmap_next(nm, n)) {
        const struct nm_str s[] = {n->name, n->hostname, n->certname,
                                   n->ipv4, n->ipv6,     n->stun_test_ip};
        hash_strings(&h, s, 6);
        const int64_t numbers[] = {n->region_id, n->stun_port, n->derp_port};
        const uint8_t node_flags[] = {n->stun_only, n->insecure, n->port80};
        crypto_blake2s_update(&h, numbers, sizeof numbers);
        crypto_blake2s_update(&h, node_flags, sizeof node_flags);
    }
    crypto_blake2s_final(&h, out);
}
void magic_derp_region_def(uint16_t id, uint8_t out[MAGIC_DERP_HASH_SIZE])
{
    const struct nm_region *g = netmap_region(magic_netmap(), id);
    memset(out, 0, MAGIC_DERP_HASH_SIZE);
    if (g)
        region_hash(g, out);
}

void magic_derp_map_hash(uint8_t out[MAGIC_DERP_HASH_SIZE])
{
    const struct nm_derp *d = magic_derp_map();
    const struct netmap *nm = magic_netmap();
    crypto_blake2s_ctx h;
    crypto_blake2s_init(&h, 16, NULL, 0);
    if (d)
        crypto_blake2s_update(&h, netmap_string(nm, d->home_params), d->home_params.len);
    for (const struct nm_region *g = netmap_regions(nm); g; g = netmap_next(nm, g)) {
        uint8_t def[MAGIC_DERP_HASH_SIZE];
        region_hash(g, def);
        crypto_blake2s_update(&h, def, sizeof def);
    }
    crypto_blake2s_final(&h, out);
}
