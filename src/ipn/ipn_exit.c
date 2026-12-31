/* Exit node edits in prefs: after ipnlocal's adjustEditPrefsLocked. Routing
 * through the chosen node is the engine's job, and using one is ipn_exit_use.c's.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "ipn/ipn_internal.h"
#include "prefs/ipn_prefs.h"
#include <stdint.h>
#include <string.h>

void ipn_exit_adjust_edit(struct ipn_prefs *p, const struct ipn_prefs *edit, const uint8_t *mask)
{
    int id_set = mask[IPF_EXIT_NODE_ID], ip_set = mask[IPF_EXIT_NODE_IP];
    /* Clearing the exit node also forgets the one to restore. */
    if (id_set && !edit->exit_node_id[0] && !mask[IPF_INTERNAL_EXIT_NODE_PRIOR])
        p->internal_exit_node_prior[0] = 0;
    if (mask[IPF_AUTO_EXIT_NODE] && !*edit->auto_exit_node &&
        !strcmp(p->exit_node_id, IPN_EXIT_AUTO_ANY))
        p->exit_node_id[0] = 0;
    /* Choosing a node by hand ends automatic selection. */
    if ((id_set || ip_set) && !mask[IPF_AUTO_EXIT_NODE])
        p->auto_exit_node[0] = 0;
}
