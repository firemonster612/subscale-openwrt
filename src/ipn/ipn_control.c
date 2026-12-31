/* The backend's control client, after ipnlocal.LocalBackend's: starting and stopping it,
 * logins, and the status it reports (setControlClientStatus). */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "base/key.h"
#include "control/control.h"
#include "crypto/crypto.h"
#include "engine/engine.h"
#include "ipn/ipn.h"
#include "ipn/ipn_internal.h"
#include "ipn/ipn_profile_data.h"
#include "magic/magicsock.h"
#include "netmap/netmap.h"
#include "prefs/ipn_prefs.h"
#include "tailcfg/tailcfg.h"
#include <stdint.h>
#include <string.h>

/* Netmap storage handed to control. */
static uint8_t ipn_control_netmap_mem[NETMAP_STORE_BYTES];

/* The running client, its map poll and pause, the server and network-lock key it was started
 * for, the engine's endpoints, sent to each new client, and its login. */
static struct {
    int running, in_map_poll, paused;
    char server_url[256];
    struct nl_public nl_pub;
    struct tailcfg_endpoint endpoints[TAILCFG_MAX_ENDPOINTS];
    size_t nendpoints;
    /* started and logged_in emulate controlclient.Auto's; auth_url is the pending interactive
     * URL, authkey the one Start was given, error the last login error. */
    struct {
        int started, logged_in;
        char auth_url[512], authkey[CONTROL_AUTHKEY_MAX], error[640];
    } login;
} ipn_control;

void ipn_control_reset(void)
{
    memset(&ipn_control, 0, sizeof ipn_control);
}

int ipn_control_running(void)
{
    return ipn_control.running;
}

void ipn_control_set_paused(int paused)
{
    if (ipn_control.running && paused != ipn_control.paused)
        control_set_paused(paused);
    ipn_control.paused = paused;
}

static void on_status(void *ctx, const struct control_status *st)
{
    (void)ctx;
    if (st->err) {
        /* Only reference vizerror failures terminate an interactive up. */
        if (st->err_user_visible)
            ipn_notify_error(st->err);
        if (!ipn_control.login.logged_in)
            fmt_copy(ipn_control.login.error, sizeof ipn_control.login.error, st->err);
        ipn_health_check();
        if (ipn_logout_pending())
            ipn_finish_logout(st->err);
        return;
    }
    if (ipn_control.login.error[0]) {
        ipn_control.login.error[0] = 0;
        ipn_health_check();
    }
    if (ipn_logout_pending() && !st->logged_in) {
        ipn_finish_logout(NULL);
        return;
    }
    int had_auth_url = ipn_control.login.auth_url[0] != 0, was_blocked = ipn_engine_blocked(),
        changed = 0;
    struct ipn_prefs *p = &ipn_b.prefs;
    ipn_control.in_map_poll = st->in_map_poll;
    magic_set_control(st->in_map_poll);
    if (st->nm)
        ipn_adopt_netmap(st->nm);
    if (st->auth_url && strcmp(st->auth_url, ipn_control.login.auth_url) != 0) {
        fmt_copy(ipn_control.login.auth_url, sizeof ipn_control.login.auth_url, st->auth_url);
        ipn_notify_browse(ipn_control.login.auth_url); /* setAuthURLLocked pops every new URL */
    }
    if (st->logged_in && (was_blocked || had_auth_url)) {
        ipn_unblock_engine();
        ipn_notify_login_finished();
    }
    if (!p->control_url[0]) {
        fmt_copy(p->control_url, sizeof p->control_url, TS_DEFAULT_CONTROL_URL);
        changed = 1;
    }
    if (st->logged_in) {
        if (!ipn_control.login.logged_in)
            crypto_wipe(ipn_control.login.authkey, sizeof ipn_control.login.authkey);
        ipn_control.login.logged_in = 1;
        if (had_auth_url) {
            ipn_control.login.auth_url[0] = 0;
            if (!p->want_running) {
                p->want_running = 1;
                changed = 1;
            }
        }
        if (p->logged_out) {
            p->logged_out = 0;
            changed = 1;
        }
        if (st->nm) { /* Status.Persist comes with a netmap */
            changed |= ipn_login_persist(p);
            changed |= ipn_tka_control_persist(p);
        }
        const struct netmap *m = ipn_netmap();
        if (m && !netmap_is_cached(m))
            changed |= ipn_persist_from_netmap(&ipn_b.prefs, m);
    }
    int exit_changed = st->nm && ipn_exit_resolve(p);
    if (exit_changed) {
        changed = 1;
        ipn_hostinfo_changed(); /* resolveExitNodeLocked tells control the chosen node */
    }
    if (st->nm && ipn_control.login.logged_in) {
        ipn_profile_create(ipn_b.profile_key, &ipn_b.prefs, ipn_netmap());
        ipn_profile_data_activate(ipn_current_profile_id());
    }
    if (changed) {
        ipn_save_current_prefs();
        ipn_notify_prefs(NULL);
    }
    if (st->nm)
        ipn_tka_netmap(st->nm);
    if (st->nm)
        ipn_cache_update(st->nm, st->maps_coalesced);
    if (st->nm && ipn_announce_netmap(st->nm))
        return;
    int reconfigured = ipn_state_machine();
    if (st->nm && !reconfigured && !exit_changed && netmap_changes_narrow(&st->changes) &&
        !ipn_services_retry_pending(ipn_services()))
        engine_netmap_changed(st->nm, &st->changes); /* UpdateNetmapDelta: no authReconfig */
    else if (st->nm && !reconfigured)
        ipn_reconfig();
}

static const struct control_cb ipn_control_callbacks = {
    .status = on_status,
    .ping = ipn_ping,
#ifndef UTS_OMIT_SDNOTIFY
    .login_attempt = ipn_login_notify_expiry,
#endif
    .login_keys = ipn_login_keys,
    .login_accepted = ipn_login_accepted,
#ifndef UTS_OMIT_HEALTH
    .map_poll = ipn_health_map_poll,
#endif
};

void ipn_control_start(const char *authkey)
{
    ipn_disconnect_control();
    /* A new Direct: nothing started, logged in or paused yet. A disconnect keeps logged_in,
     * which ipn_logout reads. */
    ipn_control.login.started = ipn_control.login.logged_in = ipn_control.paused = 0;
    ipn_control.login.auth_url[0] = 0; /* resetAuthURLLocked: the URL goes with the pending key */
    fmt_copy(ipn_control.login.authkey, sizeof ipn_control.login.authkey, authkey);
    /* LocalBackend.Start keeps the netmap, and with it the engine and an expired key's
     * NeedsLogin, until the new client's first one; a profile change has dropped it. */
    int keep = ipn_netmap() != NULL;
    if (!keep)
        ipn_reconfig(); /* before control_start reinitializes the netmap it reads */
    const struct ipn_prefs *p = &ipn_b.prefs;
    fmt_copy(ipn_control.server_url, sizeof ipn_control.server_url,
             p->control_url[0] ? p->control_url : TS_DEFAULT_CONTROL_URL);
    ipn_login_init(p);      /* a new Direct, from the saved keys */
    ipn_hostinfo_changed(); /* control is stopped: only rebuilt */
    if (ipn_nl_key(&ipn_b.prefs, &ipn_control.nl_pub))
        ipn_save_current_prefs();
    struct control_opts o = {
        .server_url = ipn_control.server_url,
        .machine_key = ipn_machine_key(),
        .disco_pub = magic_disco_public(),
        .hostinfo_json = ipn_hostinfo_json(),
        .netmap_mem = ipn_control_netmap_mem,
        .netmap_memlen = sizeof ipn_control_netmap_mem,
        .nl_pub = &ipn_control.nl_pub,
        .userspace = !ipn_tun(),
        .keep_netmap = keep,
    };
    ipn_control.running = control_start(&o, &ipn_control_callbacks, NULL) == 0;
    ipn_tka_start();
    if (!keep)
        ipn_cache_start();
    if (ipn_control.running && ipn_control.nendpoints)
        control_set_endpoints(ipn_control.endpoints, ipn_control.nendpoints);
    ipn_health_check();
}

void ipn_disconnect_control(void)
{
    if (ipn_control.running)
        control_shutdown();
    ipn_control.running = ipn_control.in_map_poll = 0;
    crypto_wipe(ipn_control.login.authkey, sizeof ipn_control.login.authkey);
    magic_set_control(0);
}

int ipn_login_cant_continue(void)
{
    return !ipn_control.login.logged_in &&
        (!ipn_control.login.started || ipn_control.login.auth_url[0]);
}

int ipn_control_logged_in(void)
{
    return ipn_control.login.logged_in;
}

void ipn_reset_auth_url(void)
{
    ipn_control.login.auth_url[0] = 0;
}

void ipn_control_forget_login(void)
{
    ipn_control.login.auth_url[0] = ipn_control.login.error[0] = 0;
}

const char *ipn_login_authkey(void)
{
    return ipn_control.login.authkey;
}

const char *ipn_auth_url(void)
{
    return ipn_control.login.auth_url;
}

const char *ipn_login_error(void)
{
    return ipn_control.login.error;
}

void ipn_begin_login(int flags)
{
    if (ipn_store_ephemeral())
        flags |= CONTROL_LOGIN_EPHEMERAL;
    ipn_tka_login(flags, ipn_control.login.authkey[0] ? ipn_control.login.authkey : NULL);
    ipn_control.login.started = 1;
}

const char *ipn_login_interactive(void)
{
    if (ipn_store_error())
        return IPN_STORE_LOGIN_REFUSED;
    if (ipn_control.login.auth_url[0])
        ipn_notify_browse(ipn_control.login.auth_url);
    else {
        ipn_ensure_machine_key();
        ipn_begin_login(CONTROL_LOGIN_INTERACTIVE);
    }
    return NULL;
}

void ipn_engine_endpoints(const struct tailcfg_endpoint *eps, size_t n)
{
    if (n > TAILCFG_MAX_ENDPOINTS)
        n = TAILCFG_MAX_ENDPOINTS;
    memcpy(ipn_control.endpoints, eps, n * sizeof *eps);
    ipn_control.nendpoints = n;
    if (ipn_control.running)
        control_set_endpoints(ipn_control.endpoints, n);
}

const struct nl_public *ipn_nl_public(void)
{
    return &ipn_control.nl_pub;
}

int ipn_in_map_poll(void)
{
    return ipn_control.in_map_poll;
}
