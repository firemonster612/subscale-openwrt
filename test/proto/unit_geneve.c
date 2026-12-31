/* Header vector from Tailscale net/packet/geneve_test.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "../support/check.h"
#include "proto/geneve.h"
#include <string.h>

int main(void)
{
    static const uint8_t wire[GENEVE_FIXED_HEADER_SIZE] = {0xc0, 0x80, 0x7a, 0x11,
                                                           0xff, 0xff, 0xff, 0};
    struct geneve_header in = {.vni = GENEVE_VNI_MAX,
                               .protocol = GENEVE_PROTOCOL_DISCO,
                               .version = GENEVE_MAX_VERSION,
                               .control = 1,
                               .vni_set = 1};
    uint8_t encoded[GENEVE_FIXED_HEADER_SIZE];
    CHECK(geneve_encode(encoded, sizeof encoded, &in) == 0);
    CHECK(!memcmp(encoded, wire, sizeof wire));

    struct geneve_header out = {0};
    CHECK(geneve_decode(&out, wire, sizeof wire) == 0);
    CHECK(out.vni == GENEVE_VNI_MAX && out.vni_set && out.control && out.version == in.version &&
          out.protocol == in.protocol);

    in.vni = UINT32_MAX;
    CHECK(geneve_encode(encoded, sizeof encoded, &in) == 0);
    CHECK(!memcmp(encoded, wire, sizeof wire));
    CHECK(geneve_decode(&out, wire, sizeof wire - 1) == -1);
    CHECK(geneve_encode(encoded, sizeof encoded - 1, &in) == -1);
    in.vni_set = 0;
    CHECK(geneve_encode(encoded, sizeof encoded, &in) == -1);
    in.vni_set = 1;
    in.version = GENEVE_MAX_VERSION + 1;
    CHECK(geneve_encode(encoded, sizeof encoded, &in) == -1);
    CHECK(!memcmp(encoded, wire, sizeof wire));
    return 0;
}
