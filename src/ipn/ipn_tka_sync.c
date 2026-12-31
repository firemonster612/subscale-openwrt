/* Tailnet lock synchronization with control, as tkaSyncIfNeeded and tkaSyncLocked in
 * ipnlocal/tailnet-lock.go: /machine/tka/bootstrap when control enables lock or turns it off
 * (ipn_tka_disable.c checks the disablement secret it sends), then
 * /machine/tka/sync/offer and /machine/tka/sync/send whenever the heads differ. A sync holds the
 * RPC helper's lease from its first exchange to its end, so it waits for a LocalAPI change
 * that holds it and then syncs with the netmap current then; a netmap arriving during a sync
 * syncs again after it, behind any change that waited. A sync that succeeds compacts the
 * store, as the reference does after each one.
 * Ported from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/log.h"
#include "ipn/ipn.h"
#include "ipn/ipn_internal.h"
#include "ipn/ipn_tka.h"
#include "ipn/ipn_tka_internal.h"
#include "netmap/netmap.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include "tka/tka.h"
#include "tka/tka_authority.h"
#include "tka/tka_store.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

enum ipn_tka_phase {
    IPN_TKA_IDLE,
    IPN_TKA_BOOTSTRAP,
    IPN_TKA_OFFER,
    IPN_TKA_SEND,
    IPN_TKA_WAITING, /* for the RPC helper; it syncs with the netmap current then */
    IPN_TKA_PHASES
};
/* again: a netmap came while an exchange ran, so the sync runs once more after it. */
static struct {
    int want, changed;
    struct tka_hash head; /* netmap.TKAHead */
    struct tka_offer offer;
    enum ipn_tka_phase phase;
    uint8_t again;
} ipn_tka_sync_state;

static void hash_field(struct json_w *w, const char *name, const struct tka_hash *hash)
{
    char text[TKA_HASH_TEXT];
    tka_hash_text(text, hash);
    json_key_str(w, name, text);
}

/* Applies a sync's outcome, then syncs again with a netmap that came while it ran. */
static void synced(const struct tka_hash *head, int changed, struct ipn_tka_outcome outcome)
{
    ipn_tka_sync_state.phase = IPN_TKA_IDLE;
    ipn_tka_synced(head, changed, outcome);
    if (ipn_tka_sync_state.again && ipn_netmap()) {
        ipn_tka_sync_state.again = 0;
        ipn_tka_netmap(ipn_netmap());
    }
}

/* Ends the sync: the helper goes to any change that waited, then the outcome is applied,
 * which may start the next sync behind that change. */
static void finish(struct ipn_tka_outcome outcome)
{
    ipn_tka_rpc_release(IPN_TKA_SYNC_LEASE);
    synced(ipn_tka_sync_state.want ? &ipn_tka_sync_state.head : NULL, ipn_tka_sync_state.changed,
           outcome);
}

/* A step failed. Over one of our bounds every peer is dropped until a sync succeeds; any
 * other failure leaves the authority as the reference does. */
static void fail(const char *what, unsigned status, struct ipn_tka_outcome outcome)
{
    log_printf("[v1] TKA sync error: %s (%u)", what, status);
    finish(outcome);
}

static void rpc_failed(unsigned status, const char *body, size_t n, const char *limit)
{
    (void)body;
    (void)n;
    static const char *const step[IPN_TKA_PHASES] = {
        [IPN_TKA_IDLE] = "",           [IPN_TKA_BOOTSTRAP] = "fetching bootstrap",
        [IPN_TKA_OFFER] = "offer RPC", [IPN_TKA_SEND] = "send RPC",
        [IPN_TKA_WAITING] = "",
    };
    fail(step[ipn_tka_sync_state.phase], status, ipn_tka_outcome_failed(limit));
}

static void exchange(enum ipn_tka_phase phase, const char *path, ipn_tka_rpc_reply *reply)
{
    ipn_tka_sync_state.phase = phase;
    ipn_tka_rpc_send(path, reply, rpc_failed);
}

/* Authority.Compact with CompactionDefaults; a failure is the sync's error, as in the
 * reference, and leaves the store as it was. */
static void compact(void)
{
    if (tka_compact(ipn_tka_authority(), ipn_tka_store(), TKA_COMPACT_MIN_CHAIN,
                    TKA_COMPACT_MIN_AGE, (int64_t)time(NULL)))
        log_printf("[v1] TKA sync error: tka compact: the stored chain could not be compacted");
}

static void on_send(const char *body, size_t n)
{
    if (!ipn_tka_active()) {
        ipn_tka_sync_state.changed = 0;
        finish(ipn_tka_outcome_ok());
        return;
    }
    char text[TKA_HASH_TEXT], ours[TKA_HASH_TEXT];
    size_t len;
    const char *head = json_value_member(body, n, "Head", &len);
    if (!head || json_value_string(head, len, text, sizeof text)) {
        fail("send RPC", 200, ipn_tka_outcome_failed(NULL));
        return;
    }
    tka_hash_text(ours, &ipn_tka_authority()->head);
    if (strcmp(text, ours) != 0)
        log_printf("TKA desync: expected consensus after sync but our head is %s and the "
                   "control plane's is %s",
                   ours, text);
    compact();
    finish(ipn_tka_outcome_ok());
}

/* Inform's updates, the offer reply's MissingAUMs, and the bound of ours one hit. */
struct updates {
    const char *aums;
    size_t len;
    const char *limit;
};
static int missing_aum(void *ctx, unsigned i, struct tka_aum *out)
{
    struct updates *u = ctx;
    const char *v = NULL;
    size_t cursor = 0, n = 0;
    for (unsigned k = 0; k <= i; k++) {
        v = json_value_item(u->aums, u->len, &cursor, &n);
        if (!v)
            return 0;
    }
    struct ipn_tka_outcome outcome = ipn_tka_rpc_load_aum(v, n, out);
    if (outcome.end != IPN_TKA_OK) {
        u->limit = outcome.limit ? outcome.limit : u->limit;
        memset(out, 0, sizeof *out); /* fails verification, as Unserialize fails the sync */
    }
    return 1;
}

/* Whether the updates extend our head: the first one's parent is the head, each later
 * one's the update before it. The new head is then the last update, further from the
 * checkpoint compaction keeps, so compacting at our head first purges nothing they need
 * and only what compacting at the new head, as the reference does after applying, would.
 * A fork may need a parent compaction purges, or win and move the reference's checkpoint
 * further back than ours. */
static int extends_head(struct updates *in)
{
    struct tka_aum *a = ipn_tka_aum();
    struct tka_hash prev = ipn_tka_authority()->head, parent;
    for (unsigned i = 0; missing_aum(in, i, a); i++) {
        if (!tka_aum_parent(a, &parent) || !tka_hash_equal(&parent, &prev))
            return 0;
        tka_aum_hash(a, &prev);
    }
    return 1;
}

/* Inform, and when the store's bound refuses updates that extend our head, again after
 * compacting makes room (AUMs that have aged since the last sync); the reference has no
 * bound. */
static int inform(struct updates *in)
{
    unsigned stored = tka_store_count(ipn_tka_store());
    int rc = tka_inform(ipn_tka_authority(), ipn_tka_store(), missing_aum, in);
    const char *bound = in->limit ? NULL : tka_limit_reason(rc);
    if (!bound || (strcmp(bound, TKA_LIMIT_AUMS) != 0 && strcmp(bound, TKA_LIMIT_MEMORY) != 0))
        return rc;
    if (!extends_head(in))
        return rc;
    compact();
    if (tka_store_count(ipn_tka_store()) >= stored)
        return rc;
    return tka_inform(ipn_tka_authority(), ipn_tka_store(), missing_aum, in);
}

/* The control offer: Head and Ancestors; an outcome. */
static struct ipn_tka_outcome control_offer(const char *body, size_t n, struct tka_offer *out)
{
    char text[TKA_HASH_TEXT];
    size_t len, cursor = 0, m;
    const char *head = json_value_member(body, n, "Head", &len), *v;
    if (!head || json_value_string(head, len, text, sizeof text) ||
        tka_hash_parse(&out->head, text, strlen(text)))
        return ipn_tka_outcome_failed(NULL);
    const char *list = json_value_member(body, n, "Ancestors", &len);
    out->n = 0;
    while (list && (v = json_value_item(list, len, &cursor, &m))) {
        if (out->n == TKA_MAX_OFFER)
            return ipn_tka_outcome_failed(TKA_LIMIT_OFFER);
        if (json_value_string(v, m, text, sizeof text) ||
            tka_hash_parse(&out->ancestors[out->n], text, strlen(text)))
            return ipn_tka_outcome_failed(NULL);
        out->n++;
    }
    return ipn_tka_outcome_ok();
}

static void on_offer(const char *body, size_t n)
{
    static struct tka_offer remote;
    struct updates in = {NULL, 0, NULL};
    if (!ipn_tka_active()) {
        ipn_tka_sync_state.changed = 0;
        finish(ipn_tka_outcome_ok()); /* disabled locally meanwhile */
        return;
    }
    struct ipn_tka_outcome outcome = control_offer(body, n, &remote);
    if (outcome.end != IPN_TKA_OK) {
        fail("offer RPC", 200, outcome);
        return;
    }
    if (tka_hash_equal(&remote.head, &ipn_tka_sync_state.offer.head)) {
        compact();
        finish(ipn_tka_outcome_ok()); /* up to date */
        return;
    }
    /* The AUMs control lacks, computed before applying any of its own. */
    struct json_w *w = ipn_tka_rpc_begin(IPN_TKA_SYNC_LEASE);
    json_key(w, "MissingAUMs");
    json_arr(w);
    int rc =
        tka_missing_aums(ipn_tka_authority(), ipn_tka_store(), &remote, ipn_tka_rpc_put_aum, w);
    if (rc) {
        fail("computing missing AUMs", 200,
             w->overflow ? ipn_tka_outcome_failed(IPN_TKA_LIMIT_REQUEST) : ipn_tka_outcome_of(rc));
        return;
    }
    json_arr_end(w);
    in.aums = json_value_member(body, n, "MissingAUMs", &in.len);
    if (in.aums && *in.aums == '[' && in.len > 2) {
        struct tka_hash before = ipn_tka_authority()->head;
        rc = inform(&in);
        if (rc) {
            fail("inform failed", 200,
                 in.limit ? ipn_tka_outcome_failed(in.limit) : ipn_tka_outcome_of(rc));
            return;
        }
        ipn_tka_sync_state.changed |= !tka_hash_equal(&before, &ipn_tka_authority()->head);
    }
    hash_field(w, "Head", &ipn_tka_authority()->head);
    json_key_bool(w, "Interactive", 0);
    exchange(IPN_TKA_SEND, "/machine/tka/sync/send", on_send);
}

static void offer(void)
{
    int rc = tka_sync_offer(ipn_tka_authority(), ipn_tka_store(), &ipn_tka_sync_state.offer);
    if (rc) {
        fail("offer", 0, ipn_tka_outcome_of(rc));
        return;
    }
    struct json_w *w = ipn_tka_rpc_begin(IPN_TKA_SYNC_LEASE);
    hash_field(w, "Head", &ipn_tka_sync_state.offer.head);
    json_key(w, "Ancestors");
    json_arr(w);
    for (unsigned i = 0; i < ipn_tka_sync_state.offer.n; i++) {
        char text[TKA_HASH_TEXT];
        tka_hash_text(text, &ipn_tka_sync_state.offer.ancestors[i]);
        json_str(w, text, strlen(text));
    }
    json_arr_end(w);
    exchange(IPN_TKA_OFFER, "/machine/tka/sync/offer", on_offer);
}

/* After the bootstrap: sync when just enabled, or still behind control. */
static void bootstrapped(void)
{
    if (ipn_tka_active() &&
        (ipn_tka_sync_state.want ||
         !tka_hash_equal(&ipn_tka_authority()->head, &ipn_tka_sync_state.head)))
        offer();
    else
        finish(ipn_tka_outcome_ok());
}

static void on_bootstrap(const char *body, size_t n)
{
    size_t len = 0;
    if (!ipn_tka_sync_state.want) { /* control turned lock off; its secret is checked in a child */
        const char *secret = json_value_member(body, n, "DisablementSecret", &len);
        ipn_tka_apply_disablement(secret, len, bootstrapped);
        return;
    }
    const char *g = json_value_member(body, n, "GenesisAUM", &len);
    if (!g) {
        fail("bootstrap: missing GenesisAUM", 200, ipn_tka_outcome_failed(NULL));
        return;
    }
    struct ipn_tka_outcome outcome = ipn_tka_bootstrap(g, len);
    if (outcome.end != IPN_TKA_OK) {
        finish(outcome);
        return;
    }
    ipn_tka_sync_state.changed = 1;
    bootstrapped();
}

static void bootstrap(void)
{
    struct json_w *w = ipn_tka_rpc_begin(IPN_TKA_SYNC_LEASE);
    if (ipn_tka_active())
        hash_field(w, "Head", &ipn_tka_authority()->head);
    else
        json_key_str(w, "Head", "");
    exchange(IPN_TKA_BOOTSTRAP, "/machine/tka/bootstrap", on_bootstrap);
}

/* The exchange netmap m asks for: IPN_TKA_BOOTSTRAP, IPN_TKA_OFFER, or IPN_TKA_IDLE for none. */
static enum ipn_tka_phase needed(const struct netmap *m)
{
    if (!m || (!ipn_tka_active() && !ipn_tka_capable(m)))
        return IPN_TKA_IDLE;
    ipn_tka_sync_state.want = netmap_tka(m, &ipn_tka_sync_state.head);
    if (ipn_tka_sync_state.want != ipn_tka_active())
        return IPN_TKA_BOOTSTRAP;
    return ipn_tka_active() && !tka_hash_equal(&ipn_tka_authority()->head, &ipn_tka_sync_state.head)
        ? IPN_TKA_OFFER
        : IPN_TKA_IDLE;
}

static void log_sync(void)
{
    char node[TKA_HASH_TEXT] = "<not-enabled>", netmap[TKA_HASH_TEXT];
    if (ipn_tka_active())
        tka_hash_text(node, &ipn_tka_authority()->head);
    tka_hash_text(netmap, &ipn_tka_sync_state.head);
    log_printf("tkaSyncIfNeeded: isEnabled=%s, wantEnabled=%s, nodeHead=%s, netmapHead=%s",
               ipn_tka_active() ? "true" : "false", ipn_tka_sync_state.want ? "true" : "false",
               node, netmap);
}

/* Nothing to exchange: an active authority is at control's head. */
static void settled(void)
{
    ipn_tka_sync_state.phase = IPN_TKA_IDLE;
    if (ipn_tka_active()) {
        log_sync();
        synced(NULL, 0, ipn_tka_outcome_ok());
    }
}

/* The lease is the sync's: it starts with the current netmap. */
static void start(enum ipn_tka_owner who)
{
    (void)who;
    ipn_tka_sync_state.changed = 0;
    enum ipn_tka_phase step = needed(ipn_netmap());
    if (step != IPN_TKA_IDLE)
        log_sync();
    if (step == IPN_TKA_BOOTSTRAP)
        bootstrap();
    else if (step == IPN_TKA_OFFER)
        offer();
    else {
        ipn_tka_rpc_release(IPN_TKA_SYNC_LEASE);
        settled();
    }
}

void ipn_tka_sync(const struct netmap *m)
{
    if (ipn_tka_sync_state.phase == IPN_TKA_WAITING) /* a waiting sync reads the latest netmap */
        return;
    if (ipn_tka_sync_state.phase != IPN_TKA_IDLE) {
        ipn_tka_sync_state.again = 1;
        return;
    }
    if (needed(m) == IPN_TKA_IDLE) {
        settled();
        return;
    }
    ipn_tka_sync_state.phase = IPN_TKA_WAITING;
    if (ipn_tka_rpc_claim(IPN_TKA_SYNC_LEASE, start) == IPN_TKA_HELD)
        start(IPN_TKA_SYNC_LEASE);
}
