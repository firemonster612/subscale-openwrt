/* The c2n netfilter-kind handler, which switches the prefs' netfilter mode (osrouter).
 * Ported from Tailscale ipn/ipnlocal/c2n.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/log.h"
#include "ipn/ipn.h"
#include "localapi/localapi_c2n.h"
#include "prefs/ipn_prefs.h"
#include <string.h>

void localapi_c2n_netfilter_kind(const struct localapi_c2n_req *q, struct localapi_c2n_res *r)
{
    log_printf("c2n: POST /netfilter-kind received");
    struct ipn_prefs p = {0};
    if (!localapi_c2n_form(q, "kind", p.netfilter_kind, sizeof p.netfilter_kind))
        p.netfilter_kind[0] = 0;
    log_printf("c2n: switching netfilter to %s", p.netfilter_kind);
    ipn_prefs_mask mask = {0};
    mask[IPF_NETFILTER_KIND] = 1;
    const char *err = ipn_edit_prefs(&p, mask);
    if (err)
        localapi_c2n_error(r, 500, err);
    else
        localapi_c2n_reply(r, 204, NULL, NULL, 0);
}
