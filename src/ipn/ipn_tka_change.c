/* Tailnet lock's changes from LocalAPI: the queue every change goes through, with one table
 * of the changes (TailnetLockInit in ipn_tka_init.c, Sign and AffectedSigs in ipn_tka_sign.c,
 * Modify in ipn_tka_modify.c, Disable in ipn_tka_disable.c, the recovery AUM's generation,
 * co-signing and submission in ipn_tka_recover.c, WrapPreauthKey in ipn_tka_wrap.c), the
 * lists their requests are parsed into, and TailnetLockForceLocalDisable, which needs no RPC.
 * A write (all but affected-sigs) and a read (affected-sigs) each run once they hold the
 * control RPC helper's lease, and
 * hold it until they end; behind the sync they wait at most for one sync, which control's
 * request timeout bounds, so each ends with an answer. A write keeps its request in this
 * file's buffer, the read its key ID in its own, and both build their RPCs in the helper's.
 * Ported from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "crypto/crypto.h"
#include "ipn/ipn.h"
#include "ipn/ipn_internal.h"
#include "ipn/ipn_tka.h"
#include "ipn/ipn_tka_internal.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_value.h"
#include "tka/tka.h"
#include "tka/tka_sign.h"
#include "tka/tka_store.h"
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Each change: how its body is parsed and how it runs once it holds the lease, the prefix of
 * its failures (LocalAPI's route text, then the backend's own) and how LocalAPI reports them
 * (FAILED or REJECTED, as the reference's route does), its route's text for a body that does
 * not decode, its lease, and whether its body is a JSON object or null (otherwise raw:
 * affected-sigs' key ID, disable's secret, a recovery AUM). */
struct change_op {
    enum ipn_tka_result (*parse)(const char *body, size_t n);
    void (*run)(void);
    const char *prefix, *bad;
    uint8_t failure, lease, json;
};
static const char invalid_json[] = "invalid JSON body",
                  invalid_verify[] = "invalid JSON for verifyRequest body";
static const struct change_op ops[] = {
    [IPN_TKA_INIT] = {ipn_tka_init_parse, ipn_tka_init_run, "initialization failed: ", invalid_json,
                      IPN_TKA_CHANGE_FAILED, IPN_TKA_WRITE_LEASE, 1},
    [IPN_TKA_SIGN] = {ipn_tka_sign_parse, ipn_tka_sign_run, "signing failed: ", invalid_json,
                      IPN_TKA_CHANGE_FAILED, IPN_TKA_WRITE_LEASE, 1},
    [IPN_TKA_MODIFY] = {ipn_tka_modify_parse, ipn_tka_modify_run,
                        "tailnet-lock modify failed: modify tailnet-lock keys: ", invalid_json,
                        IPN_TKA_CHANGE_FAILED, IPN_TKA_WRITE_LEASE, 1},
    [IPN_TKA_AFFECTED_SIGS] = {ipn_tka_affected_parse, ipn_tka_affected_run, "", invalid_json,
                               IPN_TKA_CHANGE_FAILED, IPN_TKA_READ_LEASE, 0},
    [IPN_TKA_DISABLE] = {ipn_tka_disable_parse, ipn_tka_disable_run,
                         "tailnet-lock disable failed: ", invalid_json, IPN_TKA_CHANGE_REJECTED,
                         IPN_TKA_WRITE_LEASE, 0},
    [IPN_TKA_GENERATE_RECOVERY] = {ipn_tka_generate_parse, ipn_tka_generate_run, "", invalid_verify,
                                   IPN_TKA_CHANGE_FAILED, IPN_TKA_WRITE_LEASE, 1},
    [IPN_TKA_COSIGN_RECOVERY] = {ipn_tka_recovery_parse, ipn_tka_cosign_run, "", "decoding AUM",
                                 IPN_TKA_CHANGE_FAILED, IPN_TKA_WRITE_LEASE, 0},
    [IPN_TKA_SUBMIT_RECOVERY] = {ipn_tka_recovery_parse, ipn_tka_submit_run, "", "decoding AUM",
                                 IPN_TKA_CHANGE_FAILED, IPN_TKA_WRITE_LEASE, 0},
    [IPN_TKA_WRAP_PREAUTH_KEY] = {ipn_tka_wrap_parse, ipn_tka_wrap_run, "", invalid_json,
                                  IPN_TKA_CHANGE_FAILED, IPN_TKA_WRITE_LEASE, 1},
};
/* A queued or running change, by its lease: the write's and the read's. done is NULL once
 * its client went away. */
struct slot {
    ipn_tka_change_done *done;
    void *ctx;
    uint8_t op;
};
/* The changes queued or running, and what a parse function said about a body it refused,
 * when not its route's usual text. */
static struct {
    struct slot slots[2], *running;
    char refused[IPN_TKA_ERROR_MAX];
} ipn_tka_changes;

enum ipn_tka_result ipn_tka_parse_failed(enum ipn_tka_result result, const char *text)
{
    fmt_copy(ipn_tka_changes.refused, sizeof ipn_tka_changes.refused, text);
    return result;
}

/* The write's request, parsed into buf (keys and values as CBOR items, []byte values
 * decoded) and wiped when the write ends. */
static struct {
    size_t used;
    unsigned items;
    uint16_t ends[IPN_TKA_LIST_MAX];
    uint8_t buf[TKA_AUM_MAX];
} ipn_tka_request;
int ipn_tka_list_parse(const char *obj, size_t size, const char *name, ipn_tka_item_parse *item,
                       struct ipn_tka_list *out)
{
    size_t cursor = 0, len, n;
    const char *e, *v = json_value_member(obj, size, name, &n);
    out->first = ipn_tka_request.items;
    out->n = 0;
    if (!v || json_value_is_null(v, n))
        return 0;
    if (*v != '[')
        return -1;
    while ((e = json_value_item(v, n, &cursor, &len))) {
        uint8_t *at = ipn_tka_request.buf + ipn_tka_request.used;
        size_t room = sizeof ipn_tka_request.buf - ipn_tka_request.used;
        size_t got = item(e, len, at, room);
        if (!got || ipn_tka_request.items == IPN_TKA_LIST_MAX)
            return -1;
        ipn_tka_request.used += got;
        ipn_tka_request.ends[ipn_tka_request.items++] = (uint16_t)ipn_tka_request.used;
        out->n++;
    }
    return 0;
}

const uint8_t *ipn_tka_raw_parse(const char *body, size_t n)
{
    uint8_t *at = ipn_tka_request.buf + ipn_tka_request.used;
    if (n > sizeof ipn_tka_request.buf - ipn_tka_request.used)
        return NULL;
    memcpy(at, body, n);
    ipn_tka_request.used += n;
    return at;
}

int ipn_tka_bytes_parse(const char *obj, size_t size, const char *name, size_t cap,
                        const uint8_t **out, size_t *len)
{
    size_t n, room = sizeof ipn_tka_request.buf - ipn_tka_request.used;
    const char *v = json_value_member(obj, size, name, &n);
    *out = ipn_tka_request.buf + ipn_tka_request.used;
    *len = 0;
    if (!v || json_value_is_null(v, n))
        return 0;
    if (ipn_tka_request.items == IPN_TKA_LIST_MAX ||
        json_value_base64(v, n, ipn_tka_request.buf + ipn_tka_request.used, cap < room ? cap : room,
                          len)) {
        crypto_wipe(ipn_tka_request.buf + ipn_tka_request.used,
                    cap < room ? cap : room); /* a partial decode */
        return -1;
    }
    ipn_tka_request.used += *len;
    ipn_tka_request.ends[ipn_tka_request.items++] = (uint16_t)ipn_tka_request.used;
    return 0;
}

/* Forgets the request, which may hold a disablement secret. */
static void forget_request(void)
{
    crypto_wipe(ipn_tka_request.buf, ipn_tka_request.used);
    ipn_tka_request.used = 0;
    ipn_tka_request.items = 0;
}

static size_t item_start(unsigned k)
{
    return k ? ipn_tka_request.ends[k - 1] : 0;
}

const uint8_t *ipn_tka_list_item(const struct ipn_tka_list *l, unsigned i, size_t *len)
{
    size_t start = item_start(l->first + i);
    *len = ipn_tka_request.ends[l->first + i] - start;
    return ipn_tka_request.buf + start;
}

const uint8_t *ipn_tka_list_bytes(const struct ipn_tka_list *l, size_t *len)
{
    size_t start = item_start(l->first);
    *len = l->n ? ipn_tka_request.ends[l->first + l->n - 1] - start : 0;
    return ipn_tka_request.buf + start;
}

static struct slot *slot_of(enum ipn_tka_owner who)
{
    return &ipn_tka_changes.slots[who == IPN_TKA_READ_LEASE];
}

/* Frees the slot of a change that is not running, or has just ended. */
static void free_slot(struct slot *s)
{
    if (ops[s->op].lease == IPN_TKA_WRITE_LEASE)
        forget_request();
    *s = (struct slot){0};
}

void ipn_tka_change_done_empty(const char *body, size_t n)
{
    (void)body;
    (void)n;
    ipn_tka_change_end(IPN_TKA_CHANGE_DONE, "", 0);
}

void ipn_tka_change_end(enum ipn_tka_result result, const char *text, size_t n)
{
    struct slot *s = ipn_tka_changes.running, ended = *ipn_tka_changes.running;
    ipn_tka_changes.running = NULL;
    free_slot(s);
    if (ended.done)
        ended.done(ended.ctx, result, text, n);
    ipn_tka_rpc_release(ops[ended.op].lease);
}

void ipn_tka_change_fail(const char *f, ...)
{
    char text[IPN_TKA_ERROR_MAX];
    size_t at = fmt_copy(text, sizeof text, ops[ipn_tka_changes.running->op].prefix);
    va_list ap;
    va_start(ap, f);
    vfmt(text + at, sizeof text - at, f, ap);
    va_end(ap);
    ipn_tka_change_end(ops[ipn_tka_changes.running->op].failure, text, strlen(text));
}

int ipn_tka_signer(struct tka_signer *s)
{
    const struct ipn_lock_private *key = &ipn_current_prefs()->persist.network_lock_key;
    int ok = ipn_lock_key_present(key);
    if (ok) {
        memcpy(s->seed, key->bytes, 32);
        memcpy(s->pub.b, key->bytes + 32, 32);
    }
    return ok;
}

int ipn_tka_trusted(const struct tka_signer *s)
{
    return tka_state_key(&ipn_tka_authority()->state, s->pub.b, 32) >= 0;
}

void ipn_tka_change_rpc_failed(unsigned status, const char *body, size_t n, const char *limit)
{
    char text[IPN_TKA_ERROR_MAX];
    ipn_tka_rpc_error_text(text, sizeof text, status, body, n, limit);
    ipn_tka_change_fail("%s", text);
}

/* The lease is the change's: it runs. */
static void start(enum ipn_tka_owner who)
{
    ipn_tka_changes.running = slot_of(who);
    ops[ipn_tka_changes.running->op].run();
}

static enum ipn_tka_result parse(const struct change_op *op, const char *b, size_t n)
{
    if (op->json && !json_value_object_or_null(b, n))
        return IPN_TKA_CHANGE_BAD_REQUEST;
    return op->parse(b, n);
}

void ipn_tka_change(enum ipn_tka_change_op op, const char *body, size_t n,
                    ipn_tka_change_done *done, void *ctx)
{
    char busy[IPN_TKA_ERROR_MAX];
    enum ipn_tka_owner who = ops[op].lease;
    struct slot *s = slot_of(who);
    enum ipn_tka_claim claim = ipn_tka_rpc_claim(who, start);
    if (claim == IPN_TKA_REFUSED) {
        size_t len =
            fmt(busy, sizeof busy, "%sanother tailnet lock change is in progress", ops[op].prefix);
        done(ctx, ops[op].failure, busy, len);
        return;
    }
    *s = (struct slot){done, ctx, (uint8_t)op};
    *ipn_tka_changes.refused = 0;
    enum ipn_tka_result r = parse(&ops[op], body, n);
    if (r != IPN_TKA_CHANGE_DONE) {
        const char *why = *ipn_tka_changes.refused ? ipn_tka_changes.refused : ops[op].bad;
        free_slot(s);
        done(ctx, r, why, strlen(why));
        ipn_tka_rpc_release(who);
    } else if (claim == IPN_TKA_HELD)
        start(who);
}

void ipn_tka_change_cancel(void *ctx)
{
    for (struct slot *s = ipn_tka_changes.slots; s < ipn_tka_changes.slots + 2; s++) {
        if (!s->done || s->ctx != ctx)
            continue;
        if (s == ipn_tka_changes.running) {
            s->done = NULL; /* its exchange ends it, answering nobody */
            continue;
        }
        enum ipn_tka_owner who = ops[s->op].lease;
        free_slot(s);
        ipn_tka_rpc_release(who);
    }
}

/* edit's Persist.DisallowedTKAStateIDs: cur's with id appended; 0 or -1. */
static int disallow(struct ipn_prefs *edit, const struct ipn_prefs *cur, const char *id)
{
    struct ipn_prefs_list ids;
    char item[IPN_TKA_STATE_ID_TEXT];
    size_t cursor = 0;
    int n;
    ipn_prefs_list_start(&ids, edit, IPF_DISALLOWED_TKA_STATE_IDS);
    while ((n = ipn_prefs_next_string(cur, IPF_DISALLOWED_TKA_STATE_IDS, &cursor, item,
                                      sizeof item)) >= 0)
        ipn_prefs_list_add(&ids, item, (size_t)n);
    ipn_prefs_list_add(&ids, id, strlen(id));
    return ipn_prefs_list_finish(&ids);
}

void ipn_tka_state_id_text(char out[IPN_TKA_STATE_ID_TEXT], uint64_t id1, uint64_t id2)
{
    fmt(out, IPN_TKA_STATE_ID_TEXT, "%llu:%llu", (unsigned long long)id1, (unsigned long long)id2);
}

const char *ipn_tka_local_disable(void)
{
    char id[IPN_TKA_STATE_ID_TEXT];
    if (!ipn_tka_active())
        return IPN_TKA_NOT_ACTIVE;
    const struct tka_state *state = &ipn_tka_authority()->state;
    ipn_tka_state_id_text(id, state->id1, state->id2);
    /* On failure the prefs and the authority stay, as in the reference. */
    struct ipn_prefs edit = ipn_b.prefs; /* shares the routes, which the edit leaves alone */
    if (disallow(&edit, &ipn_b.prefs, id))
        return "saving prefs: " TKA_LIMIT_TEXT("DisallowedTKAStateIDs (256 bytes)");
    if (ipn_save_prefs(ipn_b.profile_key, &edit))
        return "saving prefs: could not write the state file";
    ipn_b.prefs = edit;
    if (tka_store_remove_all(ipn_tka_store()))
        return "deleting TKA state: could not remove the state directory";
    ipn_tka_locally_disabled();
    return NULL;
}
