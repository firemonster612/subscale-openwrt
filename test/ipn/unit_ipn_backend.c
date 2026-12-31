/* The backend (ipn.c, linked without LTO) with control, the engine and tailnet lock's login
 * answered here, and prefs saves and notifies counted: login against control's registrations
 * (up --auth-key racing its own, a second interactive login, a restart), startup health, an
 * unreadable state file and automatic exit node failover. WRAP_unit_ipn_backend in mk/unit.mk
 * wraps the calls below. Control is one registration at a time, never connected. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/scratch.h"
#include "../support/wrap.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "control/control.h"
#include "crypto/crypto.h"
#include "engine/engine.h"
#include "ipn/ipn_health_watch.h"
#include "ipn/ipn_internal.h"
#include "ipn/ipn_policy.h"
#include "ipn/ipn_state.h"
#include "prefs/ipn_prefs.h"
#include <string.h>
#include <unistd.h>

static uint8_t nks[CONTROL_NKS_MAX];
static struct control_login_keys k;
static const uint8_t zero[32];
static uint64_t now;
uint64_t __real_loop_now(void);
uint64_t __wrap_loop_now(void)
{
    return now ? now : __real_loop_now();
}
WRAP_STUB(loop_now);

/* The saved key's public half, or zero without one. */
static void saved(uint8_t pub[32], const struct ipn_node_private *key)
{
    memset(pub, 0, 32);
    if (ipn_prefs_node_key_present(key))
        crypto_x25519_base(pub, key->key.b);
}

static const struct control_cb *ccb;
static unsigned logins, login_flags, saves, prefs_notes, starts, shutdowns;
static unsigned logouts, stopped_notes;
static size_t endpoint_count;
static int login_pending; /* a control_login no answer has ended */
static char browsed[64];
static char configured_exit[sizeof ipn_current_prefs()->exit_node_id];
static struct netmap map;
static uint8_t arena[8192];

int __wrap_control_start(const struct control_opts *o, const struct control_cb *cb, void *ctx)
{
    (void)o;
    (void)ctx;
    ccb = cb;
    starts++;
    return 0;
}
WRAP_STUB(control_start);
void __wrap_control_shutdown(void)
{
    shutdowns++;
}
WRAP_STUB(control_shutdown);
static unsigned logout_reply_delay;
static void logout_response(struct loop_timer *t)
{
    (void)t;
    const struct control_status status = {0};
    ccb->status(NULL, &status);
}
void __wrap_control_logout(void)
{
    static struct loop_timer reply = {.cb = logout_response};
    logouts++;
    if (logout_reply_delay) {
        CHECK(ipn_state() == IPN_STOPPED && stopped_notes == 1);
        loop_timer_set(&reply, logout_reply_delay);
    }
}
WRAP_STUB(control_logout);
void __wrap_control_set_paused(int paused)
{
    (void)paused;
}
WRAP_STUB(control_set_paused);
void __wrap_control_set_hostinfo(const char *json)
{
    (void)json;
}
WRAP_STUB(control_set_hostinfo);
void __wrap_control_set_endpoints(const struct tailcfg_endpoint *eps, size_t n)
{
    (void)eps;
    endpoint_count = n;
}
WRAP_STUB(control_set_endpoints);
void __wrap_engine_reconfig(const struct netmap *nm, const struct node_private *node_priv,
                            const struct ipn_prefs *p)
{
    (void)node_priv;
    fmt_copy(configured_exit, sizeof configured_exit, nm ? p->exit_node_id : "");
}
WRAP_STUB(engine_reconfig);
void __wrap_control_login(int flags, const char *authkey)
{
    (void)authkey;
    logins++;
    login_flags = (unsigned)flags;
    login_pending = 1;
}
WRAP_STUB(control_login);
int __real_ipn_save_prefs(const char *profile_key, const struct ipn_prefs *p);
int __wrap_ipn_save_prefs(const char *profile_key, const struct ipn_prefs *p)
{
    saves++;
    return __real_ipn_save_prefs(profile_key, p);
}
WRAP_STUB(ipn_save_prefs);
static void on_notify(const struct ipn_notify *n)
{
    prefs_notes += n->prefs != 0;
    stopped_notes += n->state == IPN_STOPPED;
    if (n->browse_to_url)
        fmt(browsed, sizeof browsed, "%s", n->browse_to_url);
}
static const struct ipn_cb backend_cb = {.notify = on_notify};

/* Control registers the keys ipn picks, then reports an auth URL or a login with a netmap. */
static void registered(unsigned flags, int followup, int regen, const char *url)
{
    const struct control_login_attempt a = {flags, 0, followup, regen, NULL, 0};
    k = (struct control_login_keys){.nks = nks, .nks_cap = sizeof nks};
    CHECK(ccb->login_keys(NULL, &a, &k) == CONTROL_KEYS_SEND);
    ccb->login_accepted(NULL, url != NULL);
    const struct control_status st = {.auth_url = url, .logged_in = !url, .nm = url ? NULL : &map};
    ccb->status(NULL, &st);
}

/* up --auth-key's start on a fresh state file: the daemon waits for login-interactive. */
static void up_start(const char *path)
{
    static const char self[] =
        "{\"Node\":{\"ID\":1,\"StableID\":\"n1\",\"User\":1,\"MachineAuthorized\":true},"
        "\"UserProfiles\":[{\"ID\":1,\"LoginName\":\"user@example.com\"}]}";
    netmap_fixture(&map, arena, sizeof arena, self, sizeof self - 1);
    unlink(path);
    CHECK(!ipn_init(path, 0, &backend_cb));
    struct ipn_prefs p;
    ipn_prefs_default(&p, IPN_ROUTES_INPUT);
    p.want_running = 1;
    logins = 0;
    login_pending = 0;
    CHECK(!ipn_start(&p, "tskey-auth-x"));
}

/* A daemon on a fresh state file, logged in with an auth key and Starting (not connected). */
static void boot(const char *path)
{
    up_start(path);
    ipn_login_interactive();
    registered(CONTROL_LOGIN_INTERACTIVE, 0, 0, NULL);
    static const char cleared[CONTROL_AUTHKEY_MAX];
    CHECK(!memcmp(ipn_login_authkey(), cleared, sizeof cleared));
    login_pending = 0;
    CHECK(ipn_have_node_key() && ipn_state() == IPN_STARTING);
}

/* Control's side of the race: the node keys it was offered, each naming no old key. */
static uint8_t offered[4][32];
static size_t noffered;

/* Control sends the pending login's registration, if there is one. */
static void send_registration(void)
{
    if (!login_pending)
        return;
    const struct control_login_attempt a = {login_flags, 0, 0, 0, NULL, 0};
    k = (struct control_login_keys){.nks = nks, .nks_cap = sizeof nks};
    CHECK(ccb->login_keys(NULL, &a, &k) == CONTROL_KEYS_SEND);
    CHECK(!memcmp(k.old.b, zero, 32));
    size_t i = 0;
    while (i < noffered && memcmp(offered[i], k.node.b, 32))
        i++;
    CHECK(i < 4);
    if (i == noffered)
        memcpy(offered[noffered++], k.node.b, 32);
}

/* Control's answer to the registration sent: the node is logged in. */
static void accept_registration(void)
{
    if (!login_pending)
        return;
    ccb->login_accepted(NULL, 0);
    const struct control_status st = {.logged_in = 1, .nm = &map};
    ccb->status(NULL, &st);
    login_pending = 0;
}

enum race {
    BEFORE_SENT, /* login-interactive before start's registration was sent */
    IN_FLIGHT,   /* while it waits for an answer */
    ACCEPTED,    /* after control accepted it */
    FAILED,      /* after it failed and was sent again */
    SECOND_UP,   /* a second up while the first one's registration waits */
};

/* up --auth-key on a node never registered offers control one node key, whenever
 * login-interactive comes; a superseded registration's key is the one offered again. */
static void auth_key_race(const char *path, enum race when)
{
    noffered = 0;
    up_start(path);
    if (when != BEFORE_SENT)
        send_registration();
    if (when == ACCEPTED)
        accept_registration();
    if (when == FAILED)
        send_registration();
    ipn_login_interactive();
    send_registration();
    if (when == FAILED)
        send_registration();
    if (when == SECOND_UP) {
        CHECK(!ipn_start(ipn_current_prefs(), "tskey-auth-x"));
        ipn_login_interactive();
        send_registration();
    }
    accept_registration();
    CHECK(noffered == 1 && ipn_have_node_key());
    ipn_shutdown();
}

/* A second interactive login starts its own registration with a new key and URL: the first
 * login's URL went with its pending key at Start. A URL that arrives after Start without
 * one (an expired key's) still reaches the client. */
static void second_interactive(const char *path)
{
    uint8_t first[32], abandoned_key[32];
    boot(path);
    saved(first, &ipn_current_prefs()->persist.private_node_key);
    ipn_login_interactive();
    CHECK(logins == 2 && login_flags == CONTROL_LOGIN_INTERACTIVE);
    registered(CONTROL_LOGIN_INTERACTIVE, 0, 0, "https://login/u1");
    memcpy(abandoned_key, k.node.b, 32);
    CHECK_STR(browsed, "https://login/u1");

    CHECK(!ipn_start(ipn_current_prefs(), NULL)); /* the second up --force-reauth */
    CHECK(logins == 3 && !ipn_auth_url()[0]);
    ipn_login_interactive();
    CHECK(logins == 4 && login_flags == CONTROL_LOGIN_INTERACTIVE);
    registered(CONTROL_LOGIN_INTERACTIVE, 0, 0, "https://login/u2");
    CHECK(memcmp(k.node.b, first, 32) && memcmp(k.node.b, abandoned_key, 32));
    CHECK_STR(browsed, "https://login/u2");

    CHECK(!ipn_start(ipn_current_prefs(), NULL));
    registered(0, 0, 1, "https://login/u3"); /* NodeKeyExpired's retry with a new key */
    CHECK_STR(browsed, "https://login/u3");
    ipn_shutdown();
}

/* A restart of a never-rotated node saves nothing at its first netmap; a rotation saves. */
static void restart_saves_nothing(const char *path)
{
    boot(path);
    ipn_shutdown();
    CHECK(!ipn_init(path, 0, &backend_cb));
    CHECK(!ipn_start(NULL, NULL));
    saves = prefs_notes = 0;
    registered(0, 0, 0, NULL);
    CHECK(!saves && !prefs_notes);
    ipn_login_interactive();
    registered(CONTROL_LOGIN_INTERACTIVE, 0, 0, "https://login/u1");
    registered(0, 1, 0, NULL);
    CHECK(saves == 1 && prefs_notes == 1);
    ipn_shutdown();
}

static void unexpected_logout(void *ctx, const char *err)
{
    (void)ctx;
    (void)err;
    CHECK(!"logout should remain pending until shutdown");
}

static void restart_during_logout(const char *path)
{
    boot(path);
    struct tailcfg_endpoint endpoint = {0};
    CHECK(!netaddr_parse_port(&endpoint.addr, "192.0.2.1:41641"));
    ipn_engine_endpoints(&endpoint, 1);
    CHECK(endpoint_count == 1);
    ipn_logout(unexpected_logout, NULL);
    CHECK(ipn_logout_pending());
    ipn_shutdown();

    CHECK(!ipn_init(path, 0, &backend_cb));
    endpoint_count = 0;
    CHECK(!ipn_start(NULL, NULL));
    CHECK(!endpoint_count);
    CHECK(!ipn_logout_pending());
    CHECK(!ipn_switch_profile(NULL));
    ipn_shutdown();
}

static void ephemeral_shutdown(const char *policy)
{
    const char *path = "mem:ignored";
    CHECK(!loop_init() && !ipn_init(path, 0, &backend_cb));
    CHECK(!ipn_start(NULL, NULL));
    logouts = 0;
    ipn_shutdown();
    CHECK(!logouts);

    write_file(policy, "{\"ReconnectAfter\":\"1ms\"}");
    ipn_policy_load(policy);
    up_start(path);
    ipn_login_interactive();
    CHECK(login_flags == (CONTROL_LOGIN_INTERACTIVE | CONTROL_LOGIN_EPHEMERAL));
    registered(login_flags, 0, 0, NULL);
    ipn_engine_status(0, 1);
    CHECK(ipn_state() == IPN_RUNNING && ipn_have_node_key());
    starts = stopped_notes = 0;
    logout_reply_delay = 20;
    ipn_shutdown();
    CHECK(logouts == 1 && stopped_notes == 1 && ipn_state() == IPN_STOPPED);
    CHECK(logins == 1 && !ipn_current_prefs()->want_running);
    CHECK(!starts && !ipn_logout_pending());
    ipn_policy_load(NULL);
}

static void pass_logout_deadline(struct loop_timer *t)
{
    (void)t;
    now += 5000;
}

static void ephemeral_shutdown_timeout(void)
{
    CHECK(!loop_init());
    boot("mem:ignored");
    logout_reply_delay = 0;
    logouts = shutdowns = 0;
    now = 1000;
    struct loop_timer advance = {.cb = pass_logout_deadline};
    loop_timer_set(&advance, 0);
    ipn_shutdown_logout();
    CHECK(logouts == 1 && shutdowns == 1 && !ipn_logout_pending());
    now = 0;
    ipn_disconnect_control();
    CHECK(shutdowns == 1);
}

/* The shown warnings, one per line. */
static const char *health(void)
{
    static char lines[1024];
    (void)ipn_health_lines(lines, sizeof lines);
    return lines;
}

static void startup_health(const char *path)
{
    static const char warming[] = "Tailscale is starting. Please wait.";
    now = 1000;
    unlink(path);
    CHECK(!ipn_init(path, 0, &backend_cb));
    CHECK(!ipn_start(NULL, NULL));
    struct ipn_prefs p;
    ipn_prefs_default(&p, IPN_ROUTES_INPUT);
    p.want_running = 1;
    CHECK(!ipn_start(&p, NULL));
    CHECK(ipn_state() == IPN_NEEDS_LOGIN);
    CHECK_STR(health(), warming);
    ipn_shutdown();

    boot(path);
    CHECK_STR(health(), warming);
    ipn_engine_status(0, 1);
    CHECK(ipn_state() == IPN_RUNNING);
    CHECK_STR(health(), "");
    ipn_prefs_mask mask = {[IPF_WANT_RUNNING] = 1};
    p.want_running = 0;
    CHECK(!ipn_edit_prefs(&p, mask));
    CHECK_STR(health(), "Tailscale is stopped.");
    ipn_shutdown();

    CHECK(!ipn_init(path, 0, &backend_cb));
    CHECK(!ipn_start(NULL, NULL));
    CHECK_STR(health(), "Tailscale is stopped.");
    ipn_shutdown();
    now = 0;
}

/* A state file the store cannot read leaves the backend in NoState, refusing to log in, while
 * the state store is unhealthy. */
static void unreadable_state_file(const char *path)
{
    write_file(path, "garbage");
    CHECK(!ipn_init(path, 0, &backend_cb) && ipn_store_error());
    struct ipn_prefs p;
    ipn_prefs_default(&p, IPN_ROUTES_INPUT);
    p.want_running = 1;
    CHECK(!ipn_start(&p, NULL));
    CHECK(ipn_state() == IPN_NO_STATE);
    CHECK_STR(ipn_login_interactive(), IPN_STORE_LOGIN_REFUSED);
    CHECK(ipn_state() == IPN_NO_STATE);
    ipn_shutdown();
    unlink(path);
}

static void automatic_exit_failover(const char *path)
{
    boot(path);
    static const char full[] =
        "{\"Node\":{\"ID\":1,\"StableID\":\"n1\",\"MachineAuthorized\":true,"
        "\"CapMap\":{\"traffic-steering\":[]}},"
        "\"Peers\":[{\"ID\":2,\"StableID\":\"first\",\"Online\":true,"
        "\"AllowedIPs\":[\"0.0.0.0/0\",\"::/0\"],\"CapMap\":{\"suggest-exit-node\":[]}},"
        "{\"ID\":3,\"StableID\":\"second\",\"Online\":false,"
        "\"AllowedIPs\":[\"0.0.0.0/0\",\"::/0\"],\"CapMap\":{\"suggest-exit-node\":[]}}]}";
    netmap_fixture(&map, arena, sizeof arena, full, sizeof full - 1);
    struct control_status status = {
        .logged_in = 1, .nm = &map, .changes = netmap_take_changes(&map)};
    ccb->status(NULL, &status);
    static const struct ipn_prefs edit = {.auto_exit_node = "any"};
    ipn_prefs_mask mask = {[IPF_AUTO_EXIT_NODE] = 1};
    CHECK(!ipn_edit_prefs(&edit, mask));
    CHECK_STR(configured_exit, "first");

    static const char delta[] = "{\"OnlineChange\":{\"2\":false,\"3\":true}}";
    netmap_apply(&map, delta, sizeof delta - 1);
    status.changes = netmap_take_changes(&map);
    CHECK(netmap_changes_narrow(&status.changes));
    ccb->status(NULL, &status);
    CHECK_STR(ipn_current_prefs()->exit_node_id, "second");
    CHECK_STR(configured_exit, "second");
    ipn_shutdown();
}

/* Disconnecting control stops its client and the map poll but keeps the netmap and the
 * login; a restart starts a new client on the same netmap; shutdown stops the client once. */
static void teardown(const char *path)
{
    boot(path);
    const struct control_status polling = {.logged_in = 1, .in_map_poll = 1, .nm = &map};
    ccb->status(NULL, &polling);
    CHECK(ipn_in_map_poll());
    starts = shutdowns = 0;
    ipn_disconnect_control();
    CHECK(shutdowns == 1 && !ipn_in_map_poll() && ipn_netmap() == &map);
    ipn_disconnect_control();
    CHECK(shutdowns == 1);
    logins = 0;
    CHECK(!ipn_start(NULL, NULL));
    CHECK(starts == 1 && shutdowns == 1 && logins == 1 && ipn_netmap() == &map);
    CHECK(ipn_state() == IPN_STARTING);
    ccb->status(NULL, &polling);
    CHECK(!ipn_start(NULL, NULL));
    CHECK(starts == 2 && shutdowns == 2 && !ipn_in_map_poll());
    ipn_shutdown();
    CHECK(shutdowns == 3);
}

int main(void)
{
    char dir[256], path[256];
    scratch_unused_file(dir, path, sizeof path, "unit_ipn_backend");
    for (enum race when = BEFORE_SENT; when <= SECOND_UP; when++)
        auth_key_race(path, when);
    second_interactive(path);
    restart_saves_nothing(path);
    if (UTS_HAS_HEALTH)
        startup_health(path);
    unreadable_state_file(path);
    automatic_exit_failover(path);
    teardown(path);
    restart_during_logout(path);
    ephemeral_shutdown(path);
    ephemeral_shutdown_timeout();
    scratch_remove(dir);
    return 0;
}
