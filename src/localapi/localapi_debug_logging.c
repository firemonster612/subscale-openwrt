/* component-debug-logging and the duration parser it shares with c2n.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/flag_integer.h"
#include "ipn/ipn.h"
#include "localapi/localapi_debug.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include <stddef.h>
#include <stdint.h>

void localapi_debug_component_log(const char *name, const char *secs, char *error, size_t cap)
{
    int64_t seconds = 0;
    if (secs)
        (void)flag_integer_atoi(secs, &seconds);
    ipn_debug_component_log(name, seconds, error, cap);
}
void localapi_serve_debug_component(struct localapi_req *r)
{
    char name[LOCALAPI_QUERY_MAX] = "", secs[LOCALAPI_QUERY_MAX], error[512];
    (void)localapi_form_value(r, "component", name, sizeof name);
    localapi_debug_component_log(name, localapi_form_value(r, "secs", secs, sizeof secs), error,
                                 sizeof error);
    localapi_reply_member(r, 200, "Error", error);
}
