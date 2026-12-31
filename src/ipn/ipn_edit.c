/* Apply masked preference edits and publish the resulting backend configuration. */
#include "base/flag_env.h"
#include "ipn/ipn.h"
#include "ipn/ipn_internal.h"
#include "metrics/metrics.h"
#include "prefs/ipn_prefs.h"
#include <stddef.h>
#include <stdint.h>

/* Validate edits before saving preferences or changing the running configuration. */
static const char *edit_prefs(const struct ipn_prefs *p, const uint8_t *mask, const char *reason,
                              enum ipn_edit_source source)
{
    if (mask[IPF_RUN_SSH] && p->run_ssh && flag_env_bool("TS_DISABLE_SSH_SERVER"))
        return "Tailscale SSH server administratively disabled";
    struct ipn_prefs candidate;
    ipn_prefs_clone(&candidate, &ipn_b.prefs, IPN_ROUTES_STAGED);
    ipn_prefs_apply(&candidate, p, mask);
    candidate.egg = ipn_b.prefs.egg;
    ipn_exit_adjust_edit(&candidate, p, mask);
    const char *err = ipn_prepare_prefs(&candidate, mask, reason, source);
    if (err)
        return err;
    int was_running = ipn_b.prefs.want_running, sync_changed = ipn_b.prefs.sync != candidate.sync;
    candidate.persist = ipn_b.prefs.persist;
    (void)ipn_exit_resolve(&candidate);
    if (ipn_save_prefs(ipn_b.profile_key, &candidate))
        return "failed to save new controlclient state";
    if (mask[IPF_WANT_RUNNING] && was_running != candidate.want_running) {
        if (candidate.want_running)
            metric_inc(PREFS_RUNNING_ON);
        else
            metric_inc(PREFS_RUNNING_OFF);
    }
    if (mask[IPF_EXIT_NODE_ID] || mask[IPF_EXIT_NODE_IP])
        ipn_exit_count_selection(candidate.exit_node_id);
    ipn_prefs_clone(&ipn_b.prefs, &candidate, IPN_ROUTES_COMMITTED);
    if (ipn_b.prefs.want_running)
        ipn_ensure_machine_key();
    ipn_hostinfo_changed();
    if (ipn_control_running() && !was_running && ipn_b.prefs.want_running)
        ipn_begin_login(0);
    if (was_running != ipn_b.prefs.want_running || sync_changed)
        ipn_state_machine();
    ipn_reconfig(); /* authReconfigLocked after every prefs edit */
    ipn_notify_prefs(NULL);
    return NULL;
}

const char *ipn_edit_prefs(const struct ipn_prefs *p, const uint8_t *mask)
{
    return edit_prefs(p, mask, NULL, IPN_EDIT_CLIENT);
}
const char *ipn_edit_prefs_reason(const struct ipn_prefs *p, const uint8_t *mask,
                                  const char *reason)
{
    return edit_prefs(p, mask, reason, IPN_EDIT_CLIENT);
}
const char *ipn_edit_prefs_from_config(const struct ipn_prefs *p, const uint8_t *mask)
{
    return edit_prefs(p, mask, NULL, IPN_EDIT_CONFIG);
}
