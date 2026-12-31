/* WireMTUsToProbe from Tailscale v1.104.7, net/tstun/mtu.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "tailcfg/tailcfg.h"
#include <stdint.h>

const uint16_t tailcfg_wire_mtu_probes[TAILCFG_MTU_PROBE_COUNT] = {
    TAILCFG_MTU, TAILCFG_SAFE_WIRE_MTU, 1400, 1500, 8000, TAILCFG_MAX_PROBE_MTU};
