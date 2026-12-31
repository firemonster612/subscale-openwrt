/* preftype.NetfilterMode's spellings, after types/preftype/netfiltermode.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "prefs/netfilter_mode.h"
#include <stdint.h>
#include <string.h>

static const char *const names[] = {
    [NETFILTER_OFF] = "off", [NETFILTER_NODIVERT] = "nodivert", [NETFILTER_ON] = "on"};

const char *netfilter_mode_name(int64_t mode)
{
    return mode >= 0 && mode < (int64_t)(sizeof names / sizeof names[0]) ? names[mode] : "???";
}

int netfilter_mode_parse(const char *text, enum netfilter_mode *mode)
{
    for (unsigned i = 0; i < sizeof names / sizeof names[0]; i++)
        if (!strcmp(text, names[i])) {
            *mode = (enum netfilter_mode)i;
            return 0;
        }
    return -1;
}
