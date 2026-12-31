/* The current node's sharing capability and profile's Taildrive shares.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "ipn/ipn_drive.h"
#include "base/fmt.h"
#include "drive/drive_supervisor.h"
#include "ipn/ipn.h"
#include "ipn/ipn_internal.h"
#include "netmap/netmap.h"
#include "prefs/ipn_prefs.h"
#include "prefs/ipn_prefs_drive.h"
#include <string.h>

static char ipn_drive_last_notified[IPN_DRIVE_SHARES_CAP];

int ipn_drive_sharing_enabled(const struct netmap *map)
{
    return map && netmap_node_has_cap(map, netmap_self(map), "drive:share");
}

static void notify_shares(const char *shares)
{
    if (*shares != '[')
        shares = "[]";
    if (strcmp(shares, ipn_drive_last_notified) != 0) {
        fmt_copy(ipn_drive_last_notified, sizeof ipn_drive_last_notified, shares);
        ipn_notify_drive(ipn_drive_last_notified);
    }
}

void ipn_drive_netmap(const struct netmap *map)
{
    notify_shares(ipn_drive_sharing_enabled(map) ? ipn_prefs_drive_shares(&ipn_b.prefs) : "[]");
}

const char *ipn_drive_notify_value(const struct ipn_notify *n, int initial)
{
    if (n->initial && initial && ipn_drive_sharing_enabled(ipn_netmap()))
        return ipn_prefs_drive_shares(&ipn_b.prefs);
    return n->drive_shares;
}

void ipn_drive_start(void)
{
    drive_supervisor_set_shares(ipn_prefs_drive_shares(&ipn_b.prefs));
}

void ipn_drive_stop(void)
{
    drive_supervisor_set_shares(NULL);
    if (ipn_drive_last_notified[0])
        ipn_drive_last_notified[0] = 0;
}

enum ipn_drive_result ipn_drive_edit(const struct ipn_drive_edit *edit)
{
    struct ipn_prefs candidate = ipn_b.prefs;
    enum ipn_drive_result result = ipn_prefs_drive_edit(&candidate, &ipn_b.prefs, edit);
    if (result != IPN_DRIVE_OK)
        return result;
    if (ipn_save_prefs(ipn_b.profile_key, &candidate))
        return IPN_DRIVE_SAVE_FAILED;
    ipn_prefs_copy(&ipn_b.prefs, &candidate, IPF_DRIVE_SHARES);
    ipn_drive_start();
    notify_shares(ipn_prefs_drive_shares(&ipn_b.prefs));
    return IPN_DRIVE_OK;
}
