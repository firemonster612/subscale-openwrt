/* Tailnet lock in the backend, as ipnlocal/tailnet-lock.go: the current profile's authority
 * (initTKALocked, tkaBootstrapFromGenesisLocked), when the netmap peer filter
 * (tkaFilterNetmapLocked) holds every peer back or judges each (ipn_tka_filter.c), and the
 * health it reports.
 * Ported from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/log.h"
#include "control/control.h"
#include "health/health.h"
#include "health/health_ids.h"
#include "ipn/ipn.h"
#include "ipn/ipn_internal.h"
#include "ipn/ipn_tka_internal.h"
#include "netmap/netmap.h"
#include "prefs/ipn_prefs.h"
#include "tka/tka.h"
#include "tka/tka_authority.h"
#include "tka/tka_store.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>

enum {
    MEM_STORE = 16 * 1024 /* without a state directory: the genesis and a few updates */
};
static const char locked_out[] =
    "this node is locked out; it will not have connectivity until it is signed. For more "
    "info, see https://tailscale.com/s/locked-out";
/* active when the current profile, profile, has an authority. */
static struct {
    struct tka_store store;
    struct tka_authority auth;
    char profile[IPN_PROFILE_KEY_MAX];
    uint8_t active;
} ipn_tka;

int ipn_tka_active(void)
{
    return ipn_tka.active;
}
struct tka_authority *ipn_tka_authority(void)
{
    return &ipn_tka.auth;
}
struct tka_store *ipn_tka_store(void)
{
    return &ipn_tka.store;
}
const char *ipn_tka_profile(void)
{
    return ipn_tka.profile;
}

/* What only this file tracks of tailnet lock: scanned once the profile's state directory
 * was read, and whether its store is in memory or the self node is locked out. limit, a
 * TKA_LIMIT_* or IPN_TKA_LIMIT_* text, is set while one of our bounds keeps the authority
 * from being built or brought up to date; every peer is dropped until a later sync
 * succeeds. refilter_due is set when that fail-closed state changed after the published
 * netmap was filtered. mem_store holds the store without a state directory, and aum the
 * genesis while bootstrapping and a log entry while it is read. */
static struct {
    const char *limit;
    uint8_t scanned, bootstrap_failed, in_memory, locked_out, refilter_due;
    struct tka_aum aum;
    uint8_t mem_store[MEM_STORE];
    /* Direct's Persist is loaded at startup and local-disable only edits the backend's. */
    struct ipn_prefs_tka_ids control_disallowed_ids;
} ipn_tka_local;

struct tka_aum *ipn_tka_aum(void)
{
    return &ipn_tka_local.aum;
}

/* chonkPathLocked: <var root>/tka-profiles/<profile ID>. */
static int chonk_dir(char *out, size_t cap)
{
    const char *root = ipn_var_root();
    return *root && *ipn_tka.profile &&
        fmt(out, cap, "%s/tka-profiles/%s", root, ipn_tka.profile) < cap;
}

static void set_head(void)
{
    char text[TKA_HASH_TEXT] = "";
    if (ipn_tka.active)
        tka_hash_text(text, &ipn_tka.auth.head);
    control_set_tka_head(text);
}

/* The tailnet lock Warnables, after each change to the state they show. */
static void push_health(void)
{
    health_update(HEALTH_TKA_LIMIT, ipn_tka_fail_closed());
    health_update(HEALTH_TKA_LOCKED_OUT,
                  ipn_tka.active && ipn_tka_local.locked_out ? locked_out : NULL);
    health_set_if(HEALTH_TKA_IN_MEMORY, ipn_tka_local.in_memory);
}

/* The only writers of the fail-closed state: the limit keeping every peer out (NULL: none),
 * and whether a locked tailnet's peers are held back until its bootstrap answers. */
static void set_limit(const char *limit)
{
    ipn_tka_local.refilter_due |= (limit != NULL) != (ipn_tka_local.limit != NULL);
    ipn_tka_local.limit = limit;
    push_health();
}
static void hold_for_bootstrap(void)
{
    ipn_tka_local.refilter_due |= ipn_tka_local.bootstrap_failed;
    ipn_tka_local.bootstrap_failed = 0;
}
static void stop_holding_for_bootstrap(void)
{
    ipn_tka_local.refilter_due |= !ipn_tka_local.bootstrap_failed;
    ipn_tka_local.bootstrap_failed = 1;
}

/* Republishes a changed authority: its head to control, the peer filter and the engine. */
static void authority_changed(void)
{
    set_head();
    control_refilter();
    ipn_health_netmap(ipn_netmap());
    ipn_reconfig();
}

struct ipn_tka_outcome ipn_tka_outcome_of(int rc)
{
    return rc ? ipn_tka_outcome_failed(tka_limit_reason(rc)) : ipn_tka_outcome_ok();
}

/* initTKALocked: the profile's stored authority, if it has one. The state directory is read
 * once per profile; whether it was read now. */
static bool open_profile(void)
{
    const char *id = ipn_current_profile_id();
    char dir[384];
    struct stat st;
    if (ipn_tka_local.scanned && !strcmp(ipn_tka.profile, id))
        return false;
    ipn_tka.active = 0;
    ipn_tka_local.in_memory = 0;
    ipn_tka_local.scanned = 1;
    ipn_tka_filter_forget();
    set_limit(NULL);
    hold_for_bootstrap();
    fmt_copy(ipn_tka.profile, sizeof ipn_tka.profile, id);
    if (!chonk_dir(dir, sizeof dir) || stat(dir, &st) || !S_ISDIR(st.st_mode))
        return true;
    int rc = tka_store_open(&ipn_tka.store, dir, NULL, 0);
    if (!rc)
        rc = tka_open(&ipn_tka.auth, &ipn_tka.store);
    if (rc) {
        log_printf("initTKALocked: initializing tka: error %d", rc);
        set_limit(tka_limit_reason(rc));
        return true;
    }
    ipn_tka.active = 1;
    push_health();
    char text[TKA_HASH_TEXT];
    tka_hash_text(text, &ipn_tka.auth.head);
    log_printf("tka initialized at head %s", text);
    return true;
}

static int disallowed(const char *want)
{
    char got[IPN_TKA_STATE_ID_TEXT];
    size_t cursor = 0;
    while (ipn_prefs_next_string(ipn_current_prefs(), IPF_DISALLOWED_TKA_STATE_IDS, &cursor, got,
                                 sizeof got) >= 0)
        if (!strcmp(got, want))
            return 1;
    return 0;
}

struct ipn_tka_outcome ipn_tka_bootstrap(const char *field, size_t n)
{
    char dir[384];
    struct tka_aum *genesis = &ipn_tka_local.aum;
    struct ipn_tka_outcome outcome = ipn_tka_rpc_load_aum(field, n, genesis);
    if (outcome.end != IPN_TKA_OK) {
        log_printf("[v1] TKA sync error: bootstrap: reading genesis");
        return outcome;
    }
    if (ipn_prefs_count(ipn_current_prefs(), IPF_DISALLOWED_TKA_STATE_IDS)) {
        uint64_t id[2];
        char text[IPN_TKA_STATE_ID_TEXT];
        if (tka_aum_state_id(genesis, id)) {
            log_printf("[v1] TKA sync error: bootstrap: invalid genesis: missing State");
            return ipn_tka_outcome_failed(NULL);
        }
        ipn_tka_state_id_text(text, id[0], id[1]);
        if (disallowed(text)) {
            log_printf("[v1] TKA sync error: bootstrap: TKA with stateID of \"%s\" is disallowed "
                       "on this node",
                       text);
            return ipn_tka_outcome_failed(NULL);
        }
    }
    int rc;
    if (chonk_dir(dir, sizeof dir)) {
        rc = tka_store_open(&ipn_tka.store, dir, NULL, 0);
    } else {
        log_printf("tailnet-lock using in-memory storage; no state directory");
        ipn_tka_local.in_memory = 1;
        rc = tka_store_open(&ipn_tka.store, NULL, ipn_tka_local.mem_store,
                            sizeof ipn_tka_local.mem_store);
    }
    if (!rc)
        rc = tka_bootstrap(&ipn_tka.auth, &ipn_tka.store, genesis);
    if (rc)
        log_printf("[v1] TKA sync error: bootstrap: tka bootstrap: error %d", rc);
    ipn_tka.active = !rc;
    push_health();
    return ipn_tka_outcome_of(rc);
}

static void drop_authority(void)
{
    ipn_tka.active = 0;
    ipn_tka_filter_forget();
    set_limit(NULL);
}

void ipn_tka_locally_disabled(void)
{
    ipn_tka.active = 0;
    ipn_tka_filter_forget();
    ipn_tka_local.limit = NULL;
    hold_for_bootstrap();
}

int ipn_tka_disabled(void)
{
    if (tka_store_remove_all(&ipn_tka.store))
        return -1;
    drop_authority();
    hold_for_bootstrap();
    authority_changed();
    return 0;
}

int ipn_tka_capable(const struct netmap *m)
{
    const struct nm_node *self = m ? netmap_self(m) : NULL;
    return netmap_node_has_cap(m, self, "https://tailscale.com/cap/tailnet-lock");
}

/* tkaFilterNetmapLocked, as the netmap's peer filter. */
static int judge_peers(const struct netmap *m, uint8_t *drop)
{
    struct tka_hash head;
    ipn_tka_local.locked_out = 0;
    ipn_tka_local.refilter_due = 0;
    /* Fail closed while one of our bounds is hit, and keep a locked tailnet's peers out
     * until the first bootstrap answers. */
    if (ipn_tka_local.limit ||
        (!ipn_tka.active && netmap_tka(m, &head) && ipn_tka_capable(m) &&
         !ipn_tka_local.bootstrap_failed)) {
        ipn_tka_filter_hold(m, drop);
        return 1;
    }
    if (!ipn_tka.active) {
        ipn_tka_filter_forget();
        return 0;
    }
    ipn_tka_local.locked_out = ipn_tka_filter_judge(m, drop);
    return 1;
}
static int filter_peers(const struct netmap *m, uint8_t *drop)
{
    int filtered = judge_peers(m, drop);
    push_health();
    return filtered;
}

void ipn_tka_start(void)
{
    ipn_prefs_read_tka_ids(ipn_current_prefs(), &ipn_tka_local.control_disallowed_ids);
    control_set_peer_filter(filter_peers);
    open_profile();
    set_head();
}

int ipn_tka_control_persist(struct ipn_prefs *p)
{
    return ipn_prefs_restore_tka_ids(p, &ipn_tka_local.control_disallowed_ids);
}

void ipn_tka_netmap(const struct netmap *m)
{
    if (open_profile())
        authority_changed();
    ipn_tka_sync(m);
}

void ipn_tka_synced(const struct tka_hash *head, int changed, struct ipn_tka_outcome outcome)
{
    if (head)
        ipn_tka_filter_synced(head);
    if (outcome.end == IPN_TKA_OVER_LIMIT) {
        log_printf("tailnet lock: over this client's limit on %s; blocking every peer",
                   outcome.limit);
        set_limit(outcome.limit);
    } else if (outcome.end == IPN_TKA_OK || changed) {
        set_limit(NULL); /* built or updated within our bounds */
    } else if (!ipn_tka.active) {
        stop_holding_for_bootstrap(); /* as the reference, peers are no longer held back */
    }
    if (changed || ipn_tka_local.refilter_due || ipn_tka_filter_restricted())
        authority_changed();
    else
        set_head();
}

const char *ipn_tka_fail_closed(void)
{
    static char text[128];
    if (!ipn_tka_local.limit)
        return NULL;
    fmt(text, sizeof text, "Tailnet Lock is blocking every peer: " TKA_LIMIT_TEXT("%s"),
        ipn_tka_local.limit);
    return text;
}
