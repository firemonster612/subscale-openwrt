/* Profile changes and logout reset the control session and node identity. */
#include "base/log.h"
#include "base/loop.h"
#include "control/control.h"
#include "engine/engine.h"
#include "ipn/ipn.h"
#include "ipn/ipn_internal.h"
#include "ipn/ipn_policy.h"
#include "ipn/ipn_profile_data.h"
#include "metrics/metrics.h"
#include "prefs/ipn_prefs.h"
#include <stdint.h>
#include <string.h>

/* The logout waiting for control, and its recipient. */
static struct {
    void (*done)(void *ctx, const char *err);
    void *ctx;
    int shutting_down;
} ipn_logout_wait;

void ipn_session_reset(void)
{
    memset(&ipn_logout_wait, 0, sizeof ipn_logout_wait);
}

int ipn_logout_pending(void)
{
    return ipn_logout_wait.done != NULL;
}

const char *ipn_current_profile_id(void)
{
    return ipn_profile_id(ipn_b.profile_key);
}

const char *ipn_switch_profile(const char *id)
{
    if (id && !strcmp(id, ipn_current_profile_id()))
        return NULL;
    if (ipn_logout_wait.done)
        return "logout already in progress";
    struct ipn_prefs p;
    char key[IPN_PROFILE_KEY_MAX] = "";
    ipn_prefs_default(&p, IPN_ROUTES_STAGED);
    p.logged_out = 1;
    if (id) {
        if (ipn_profile_key(ipn_profile_get(id), key))
            return "profile not found";
        if (ipn_read_saved_prefs(key, &p))
            return "parsing saved prefs";
    }
    if (id && ipn_store_put(IPN_KEY_CURRENT_PROFILE, key, strlen(key)))
        return "writing current profile";
    if (id)
        metric_inc(PROFILES_SWITCH);
    else
        metric_inc(PROFILES_NEW);
    memcpy(ipn_b.profile_key, key, sizeof key);
    ipn_profile_data_activate(ipn_current_profile_id());
    ipn_prefs_clone(&ipn_b.prefs, &p, IPN_ROUTES_COMMITTED);
    ipn_control_forget_login();
    ipn_exit_forget_suggestion();
    ipn_reset_for_profile_change();
    ipn_login_forget();
    engine_reset();
    return ipn_start(NULL, NULL);
}

const char *ipn_new_profile(void)
{
    return ipn_store_error() ? IPN_STORE_LOGIN_REFUSED : ipn_switch_profile(NULL);
}

const char *ipn_delete_profile(const char *id)
{
    struct ipn_profile profile = ipn_profile_get(id);
    if (!profile.json)
        return NULL;
    char key[IPN_PROFILE_KEY_MAX];
    if (ipn_profile_key(profile, key))
        return "profile not found";
    int current = !strcmp(id, ipn_current_profile_id());
    if (ipn_profile_delete(key))
        return "deleting profile";
    return current ? ipn_switch_profile(NULL) : NULL;
}

const char *ipn_reset_auth(void)
{
    const char *err = ipn_check_prefs(&ipn_b.prefs);
    if (err)
        return err;
    if (ipn_logout_wait.done)
        return "logout already in progress";
    metric_inc(PROFILES_DELETE_ALL);
    for (;;) {
        struct ipn_profile profile = ipn_profile_next((struct ipn_profile){0});
        if (!profile.json)
            break;
        char key[IPN_PROFILE_KEY_MAX];
        if (ipn_profile_key(profile, key))
            return "profile not found";
        if (ipn_profile_delete(key))
            return "deleting profile";
    }
    if (ipn_store_put(IPN_KEY_MACHINE, NULL, 0))
        return "clearing machine key";
    ipn_machine_key_forget();
    return ipn_switch_profile(NULL);
}

void ipn_finish_logout(const char *err)
{
    void (*done)(void *, const char *) = ipn_logout_wait.done;
    void *ctx = ipn_logout_wait.ctx;
    ipn_logout_wait.done = NULL;
    if (!err && ipn_b.profile_key[0]) { /* pm.DeleteProfile, then a fresh start */
        if (ipn_profile_delete(ipn_b.profile_key))
            err = "deleting profile";
        ipn_b.profile_key[0] = 0;
    }
    if (!err && !ipn_logout_wait.shutting_down) {
        err = ipn_switch_profile(NULL);
    }
    done(ctx, err);
}

static void logout_detached(void *ctx, const char *err)
{
    (void)ctx;
    (void)err;
}

void ipn_logout_cancel(void *ctx)
{
    if (ipn_logout_wait.done && ipn_logout_wait.ctx == ctx) {
        /* Keep logout pending so daemon cleanup still runs; only detach its HTTP recipient. */
        ipn_logout_wait.done = logout_detached;
        ipn_logout_wait.ctx = NULL;
    }
}

void ipn_logout(void (*done)(void *ctx, const char *err), void *ctx)
{
    if (!ipn_control_logged_in() && !ipn_have_node_key()) {
        done(ctx, NULL);
        return;
    }
    if (ipn_logout_wait.done) {
        done(ctx, "logout already in progress");
        return;
    }
    struct ipn_prefs p = ipn_b.prefs; /* shares the routes, which the edit leaves alone */
    ipn_prefs_mask mask = {0};
    p.want_running = 0;
    p.logged_out = 1;
    mask[IPF_WANT_RUNNING] = mask[IPF_LOGGED_OUT] = 1;
    const char *err = ipn_edit_prefs(&p, mask);
    if (!err && !ipn_control_running())
        err = "no controlclient";
    if (err) {
        done(ctx, err);
        return;
    }
    ipn_logout_wait.done = done;
    ipn_logout_wait.ctx = ctx;
    control_logout();
}

static void shutdown_logout_done(void *ctx, const char *err)
{
    if (err)
        log_printf("failed to log out ephemeral node on shutdown after %u ms: %s",
                   (unsigned)(loop_now() - *(const uint64_t *)ctx), err);
    else
        log_printf("logged out ephemeral node on shutdown");
    loop_stop();
}

static void shutdown_logout_deadline(struct loop_timer *t)
{
    (void)t;
    ipn_disconnect_control();
    ipn_finish_logout("context deadline exceeded");
}

void ipn_shutdown_logout(void)
{
    if (!ipn_store_ephemeral())
        return;
    if (!ipn_have_node_key()) {
        log_printf("logged out ephemeral node on shutdown");
        return;
    }
    uint64_t start = loop_now();
    struct loop_timer deadline = {.cb = shutdown_logout_deadline};
    loop_timer_set(&deadline, 5000);
    ipn_logout_wait.shutting_down = 1;
    if (ipn_logout_pending()) {
        ipn_logout_wait.done = shutdown_logout_done;
        ipn_logout_wait.ctx = &start;
    } else
        ipn_logout(shutdown_logout_done, &start);
    ipn_policy_stop_reconnect();
    /* A second signal can wake the loop while the control request is still pending. */
    while (ipn_logout_pending())
        if (loop_run() < 0)
            ipn_finish_logout("event loop failed");
    loop_timer_stop(&deadline);
}
