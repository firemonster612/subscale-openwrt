/* The backend state machine, after ipnlocal.LocalBackend: Start, login,
 * EditPrefs, Logout, control status callbacks and nextStateLocked. */
#define _GNU_SOURCE
#include "ipn/ipn.h"
#include "base/flag_env.h"
#include "base/fmt.h"
#include "base/gotime.h"
#include "base/log.h"
#include "base/loop.h"
#include "conn25/conn25.h"
#include "control/control.h"
#include "dns/dns.h"
#include "dns/dns_os.h"
#include "engine/engine.h"
#include "health/health.h"
#include "health/health_ids.h"
#include "ipn/ipn_appc.h"
#include "ipn/ipn_config.h"
#include "ipn/ipn_drive.h"
#include "ipn/ipn_internal.h"
#include "ipn/ipn_policy.h"
#include "ipn/ipn_profile_data.h"
#include "ipn/ipn_routecheck.h"
#include "ipn/ipn_sdnotify.h"
#include "ipn/ipn_state.h"
#include "ipn/ipn_tka.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "os/netfilter.h"
#include "os/router.h"
#include "prefs/ipn_prefs.h"
#include "prefs/netfilter_mode.h"
#include "tailcfg/tailcfg.h"
#include <stdint.h>
#include <string.h>
#include <time.h>

struct ipn_backend ipn_b;
/* The backend's own state: the daemon's callbacks, whether it runs a TUN device, where the
 * state machine stands with the inputs only it keeps (engine updates blocked until a login
 * finishes, a live engine), and the netmap, with its self node's key expiry armed on each
 * one. */
static struct ipn_core {
    const struct ipn_cb *cb;
    int tun, blocked, engine_connected;
    enum ipn_state state;
    const struct netmap *nm;
    struct {
        struct loop_timer timer;
        int expired;
    } expiry;
} ipn_core;

int ipn_have_node_key(void)
{
    return ipn_b.prefs.persist.present &&
        ipn_prefs_node_key_present(&ipn_b.prefs.persist.private_node_key);
}
void ipn_save_current_prefs(void)
{
    ipn_save_prefs(ipn_b.profile_key, &ipn_b.prefs);
}

const struct ipn_cb *ipn_callbacks(void)
{
    return ipn_core.cb;
}
const struct ipn_service *ipn_services(void)
{
    static const struct ipn_service none = {0};
    return ipn_core.cb && ipn_core.cb->services ? ipn_core.cb->services : &none;
}
/* Reconfigures every service; 1 when one's Hostinfo fields changed. */
static int reconfig_services(const struct netmap *map, const struct ipn_prefs *prefs)
{
    int changed = 0;
    for (const struct ipn_service *s = ipn_services(); s->reconfig; s++)
        changed |= s->reconfig(map, prefs);
    return changed;
}
int ipn_services_retry_pending(const struct ipn_service *services)
{
    for (const struct ipn_service *s = services; s->reconfig; s++)
        if (s->retry_pending && s->retry_pending())
            return 1;
    return 0;
}

static enum ipn_state next_state(void)
{
    const struct ipn_prefs *p = &ipn_b.prefs;
    if (ipn_store_error())
        return IPN_NO_STATE;
    if (!p->want_running && !p->logged_out && !ipn_core.blocked && ipn_have_node_key())
        return IPN_STOPPED;
    if (!ipn_core.nm) {
        if ((ipn_control_running() && ipn_login_cant_continue()) || p->logged_out)
            return IPN_NEEDS_LOGIN;
        return ipn_core.state == IPN_STOPPED ? IPN_STARTING : ipn_core.state;
    }
    if (!p->want_running)
        return IPN_STOPPED;
    if (ipn_core.expiry.expired)
        return IPN_NEEDS_LOGIN;
    const struct nm_node *self = netmap_self(ipn_core.nm);
    if (self && !self->machine_authorized)
        return IPN_NEEDS_MACHINE_AUTH;
    if (ipn_core.state == IPN_NEEDS_MACHINE_AUTH)
        return IPN_STARTING;
    if (ipn_core.state == IPN_STARTING)
        return ipn_core.engine_connected ? IPN_RUNNING : IPN_STARTING;
    return ipn_core.state == IPN_RUNNING ? IPN_RUNNING : IPN_STARTING;
}

/* The router's firewall from prefs and the self node's capabilities. */
static void apply_firewall_prefs(void)
{
    const struct netmap *map = ipn_netmap();
    const struct nm_node *self = map ? netmap_self(map) : NULL;
    const struct ipn_prefs *p = ipn_current_prefs();
    const char *kind = p->netfilter_kind;
    if (!*kind) {
        if (netmap_node_has_cap(map, self, TAILCFG_CAP_LINUX_IPTABLES))
            kind = "iptables";
        else if (netmap_node_has_cap(map, self, TAILCFG_CAP_LINUX_NFTABLES))
            kind = "nftables";
    }
    struct netfilter_prefs firewall = {
        .mode = (enum netfilter_mode)p->netfilter_mode,
        .snat_subnet_routes = !p->no_snat,
        .stateful_filtering = p->no_stateful_filtering == OPT_FALSE,
        .remove_cgnat_drop_rule = netmap_node_has_cap(map, self, "disable-linux-cgnat-drop-rule"),
    };
    fmt_copy(firewall.kind, sizeof firewall.kind, kind);
    router_netfilter_prefs(&firewall);
}

/* authReconfig, or the empty Reconfig enterStateLocked makes once stopped
 * or logged out: the engine runs with a netmap while Starting or Running. */
void ipn_reconfig(void)
{
    ipn_appc_reconfig(ipn_core.nm);
    int run = ipn_core.nm && ipn_b.prefs.want_running &&
        (ipn_core.state == IPN_STARTING || ipn_core.state == IPN_RUNNING);
    if (ipn_core.tun)
        apply_firewall_prefs();
    engine_connreject_configure(ipn_core.nm);
    conn25_advertise(ipn_b.prefs.app_connector.advertise);
    engine_reconfig(run ? ipn_core.nm : NULL, ipn_node_key(), &ipn_b.prefs);
    if (reconfig_services(run ? ipn_core.nm : NULL, &ipn_b.prefs))
        ipn_hostinfo_changed();
    if (ipn_core.tun)
        dns_os_reconfig(run ? ipn_core.nm : NULL,
                        ipn_b.prefs.corp_dns ? DNS_ACCEPT_ON : DNS_ACCEPT_OFF);
    ipn_health_check();
}

int ipn_state_machine(void)
{
    enum ipn_state old = ipn_core.state, next = next_state();
    ipn_core.state = next;
    ipn_health_state();
    if (next == IPN_RUNNING && old != IPN_RUNNING)
        ipn_reset_auth_url();
    /* shouldPauseControlClientLocked: map polling stops while Stopped with a netmap. */
    ipn_control_set_paused(ipn_b.prefs.sync == OPT_FALSE || (next == IPN_STOPPED && ipn_core.nm));
    if (next == old)
        return 0;
    log_printf("Switching ipn state %s -> %s (WantRunning=%s, nm=%s)", ipn_state_name(old),
               ipn_state_name(next), ipn_b.prefs.want_running ? "true" : "false",
               ipn_core.nm ? "true" : "false");
    ipn_notify_state(next);
    if (next == IPN_NEEDS_LOGIN) {
        ipn_sdnotify_status("Needs login: %s", ipn_auth_url());
        ipn_core.blocked = 1;
    }
    if ((old == IPN_RUNNING || old == IPN_STARTING) && !ipn_b.prefs.want_running)
        ipn_status_retain_peers();
    if (old != IPN_NO_STATE || next != IPN_NEEDS_LOGIN)
        ipn_reconfig();
    if (next == IPN_STOPPED && !*ipn_auth_url())
        ipn_sdnotify_status("Stopped; run 'tailscale up' to log in");
    if (next == IPN_RUNNING)
        ipn_sdnotify_connected(ipn_core.nm);
    return 1;
}

void ipn_engine_status(unsigned live_peers, unsigned live_derps)
{
    ipn_core.engine_connected = live_peers != 0 || live_derps != 0;
    if (!ipn_state_machine())
        ipn_health_check();
    ipn_notify_engine();
}

void ipn_engine_netinfo(const char *json)
{
    ipn_hostinfo_set_netinfo(json);
    ipn_cache_update_home();
    if (ipn_exit_resolve(&ipn_b.prefs)) {
        ipn_save_current_prefs();
        ipn_reconfig();
    }
    ipn_hostinfo_changed();
    ipn_health_check();
}

/* A realtime KeyExpiry is armed on the loop's monotonic clock after each map. */
static void check_key_expiry(struct loop_timer *timer)
{
    struct timespec now = loop_wall_clock();
    const struct nm_node *self = ipn_core.nm ? netmap_self(ipn_core.nm) : NULL;
    struct gotime expiry = self ? self->key_expiry : (struct gotime){0};
    int64_t ms = expiry.sec ? (expiry.sec - GO_UNIX_OFFSET - now.tv_sec) * 1000 +
            (int64_t)expiry.nsec / 1000000 - now.tv_nsec / 1000000
                            : 0;
    ipn_core.expiry.expired = expiry.sec && ms < 0;
    if (expiry.sec && !ipn_core.expiry.expired)
        loop_timer_set(timer, (uint64_t)ms + 1);
    if (ipn_core.expiry.expired)
        ipn_state_machine();
}

void ipn_adopt_netmap(const struct netmap *m)
{
    if (!ipn_core.nm)
        ipn_status_reset_peers();
    ipn_core.nm = m;
    conn25_reconfig(m);
    ipn_health_netmap(m);
    loop_timer_stop(&ipn_core.expiry.timer);
    check_key_expiry(&ipn_core.expiry.timer);
}

void ipn_reset_for_profile_change(void)
{
    ipn_routecheck_reset();
    ipn_appc_reset();
    conn25_reset();
    ipn_core.blocked = ipn_core.engine_connected = 0;
    ipn_status_retain_peers();
    ipn_core.nm = NULL;
    ipn_health_netmap(NULL);
    loop_timer_stop(&ipn_core.expiry.timer);
    ipn_core.expiry.expired = 0;
}

int ipn_engine_blocked(void)
{
    return ipn_core.blocked;
}

void ipn_unblock_engine(void)
{
    ipn_core.blocked = 0;
}

int ipn_key_expired(void)
{
    return ipn_core.expiry.expired;
}

/* The local.go check of each netmap: when the opt-out is on and the tailnet requires
 * logging (DataPlaneAuditLogs), the error, also a health warning until restart; else NULL. */
static const char *logging_required(const struct netmap *m)
{
    const struct nm_node *self = netmap_self(m);
    if (!flag_env_no_logs_no_support() ||
        !netmap_node_has_cap(m, self, TAILCFG_CAP_DATA_PLANE_AUDIT_LOGS))
        return NULL;
    health_set(HEALTH_LOCAL_LOG, HEALTH_LOGGING_REQUIRED);
    return HEALTH_LOGGING_REQUIRED;
}

int ipn_announce_netmap(const struct netmap *m)
{
    ipn_notify_map(m);
    ipn_drive_netmap(m);
    ipn_routecheck_netmap(m);
    const char *suggestion_error;
    (void)ipn_suggest_exit(&suggestion_error);
    const char *refused = logging_required(m);
    if (!refused)
        return 0;
    ipn_b.prefs.want_running = 0;
    if (!netmap_is_cached(m))
        ipn_save_current_prefs();
    ipn_notify_prefs(refused);
    return 1;
}

int ipn_init(const char *state_path, int tun, const struct ipn_cb *cb)
{
    ipn_drive_stop();
    ipn_prefs_clear(&ipn_b.prefs, IPN_ROUTES_COMMITTED);
    ipn_b.profile_key[0] = 0;
    ipn_hostinfo_reset();
    /* Tests call ipn_init repeatedly in one process. State a test can observe across inits
     * gets a <module>_reset here. */
    ipn_health_reset();
    ipn_routecheck_init();
    ipn_machine_key_forget();
    ipn_control_reset();
    ipn_session_reset();
    ipn_appc_reset();
    conn25_reset();
    ipn_profile_data_activate("");
    ipn_exit_forget_suggestion();
    ipn_status_reset_peers();
    ipn_core = (struct ipn_core){
        .cb = cb, .tun = tun, .state = IPN_NO_STATE, .expiry.timer.cb = check_key_expiry};
    if (ipn_store_open(state_path))
        log_printf("store.New failed: %s; starting with in-memory store with a health warning",
                   ipn_store_error());
    health_update(HEALTH_STORE, ipn_store_error());
    ipn_debug_component_restore();
    int rc = ipn_load_profile(ipn_b.profile_key, &ipn_b.prefs);
    if (!rc) {
        ipn_profile_data_activate(ipn_current_profile_id());
        ipn_profile_metrics();
        if (!*ipn_b.profile_key)
            metric_inc(PROFILES_NEW);
        else
            metric_inc(PROFILES_SWITCH);
    }
    return rc;
}

const char *ipn_start(const struct ipn_prefs *update, const char *authkey)
{
    if (update) {
        struct ipn_prefs p;
        ipn_prefs_clone(&p, update, IPN_ROUTES_STAGED);
        const char *err = ipn_prepare_prefs(&p, NULL, NULL, IPN_EDIT_CLIENT);
        if (err)
            return err;
        p.persist = ipn_b.prefs.persist; /* Start never takes keys from a client */
        ipn_prefs_clone(&ipn_b.prefs, &p, IPN_ROUTES_COMMITTED);
        (void)ipn_exit_resolve(&ipn_b.prefs);
        ipn_save_current_prefs();
    } else
        ipn_policy_apply(&ipn_b.prefs, NULL);
    if (!authkey)
        authkey = ipn_config_authkey();
    char policy_auth[CONTROL_AUTHKEY_MAX];
    if (!authkey && !ipn_have_node_key())
        authkey = ipn_policy_string(IPN_POLICY_AUTH_KEY, policy_auth, sizeof policy_auth);
    ipn_core.state = IPN_NO_STATE; /* setStateLocked: no notification */
    if (ipn_b.prefs.want_running)
        ipn_ensure_machine_key();
    ipn_control_start(authkey ? authkey : "");
    ipn_notify_prefs(NULL);
    ipn_drive_start();
    /* startLocked logs in with a node key or for a config file that wants the node running;
     * an auth key alone waits for login-interactive, so up --auth-key registers once. */
    int conf_running = ipn_config_active() && ipn_b.prefs.want_running;
    if (!ipn_b.prefs.logged_out && (ipn_have_node_key() || conf_running))
        ipn_begin_login(0);
    ipn_state_machine();
    /* Start's RequestStatus: a kept engine that is connected goes on to Running. */
    if (ipn_core.state == IPN_STARTING && ipn_core.engine_connected)
        ipn_state_machine();
    return NULL;
}

void ipn_shutdown(void)
{
    ipn_drive_stop();
    ipn_routecheck_shutdown();
    ipn_appc_reset();
    conn25_reset();
    ipn_shutdown_logout();
    reconfig_services(NULL, NULL);
    loop_timer_stop(&ipn_core.expiry.timer);
    dns_os_close();
    engine_reconfig(NULL, NULL, NULL);
    ipn_disconnect_control();
    ipn_login_forget();
    ipn_tka_kdf_stop();
}

enum ipn_state ipn_state(void)
{
    return ipn_core.state;
}
const struct ipn_prefs *ipn_current_prefs(void)
{
    return &ipn_b.prefs;
}
int ipn_tun(void)
{
    return ipn_core.tun;
}
const struct netmap *ipn_netmap(void)
{
    return ipn_core.nm;
}
