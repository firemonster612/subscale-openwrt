/* Ported from Tailscale net/packet/geneve.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "proto/geneve.h"
#include "base/bytes.h"
#include <stddef.h>
#include <stdint.h>

#define GENEVE_CONTROL_BIT 0x80

int geneve_encode(uint8_t *p, size_t n, const struct geneve_header *h)
{
    if (n < GENEVE_FIXED_HEADER_SIZE || !h->vni_set || h->version > GENEVE_MAX_VERSION)
        return -1;
    p[0] = (uint8_t)(h->version << 6);
    p[1] = h->control ? GENEVE_CONTROL_BIT : 0;
    put_be16(p + 2, h->protocol);
    put_be32(p + 4, (h->vni & GENEVE_VNI_MAX) << 8);
    return 0;
}

int geneve_decode(struct geneve_header *h, const uint8_t *p, size_t n)
{
    if (n < GENEVE_FIXED_HEADER_SIZE)
        return -1;
    h->version = p[0] >> 6;
    if (p[1] & GENEVE_CONTROL_BIT)
        h->control = 1;
    h->protocol = be16(p + 2);
    h->vni = be32(p + 4) >> 8;
    h->vni_set = 1;
    return 0;
}
