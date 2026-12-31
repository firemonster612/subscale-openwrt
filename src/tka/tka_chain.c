/* The AUM chain: state at an AUM, fork resolution, Open, Bootstrap, Inform and the parent a
 * retroactive revocation forks from, as tka/tka.go.
 * Walks the store's index of hashes and parents and reads one AUM at a time.
 * Ported from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "tka/tka.h"
#include "tka/tka_authority.h"
#include "tka/tka_internal.h"
#include "tka/tka_store.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum {
    MAX_ITER = 2000 /* maxScanIterations */
};
static int load(struct tka_store *s, int i, struct tka_aum *a)
{
    return i < 0 ? TKA_ENOENT : tka_store_get(s, &s->e[i].hash, a);
}

/* Index entry i's AUM into a, trusted because the store commits only verified AUMs. */
static int load_committed(struct tka_store *s, int i, struct tka_aum *a, struct tka_verified *out)
{
    out->a = a;
    return load(s, i, a);
}

int tka_state_at(struct tka_store *s, const struct tka_hash *hash, struct tka_state *out)
{
    struct tka_aum aum;
    int path[TKA_MAX_AUMS], n = 0, cur = tka_store_find(s, hash), rc;
    struct tka_verified v;
    if (cur < 0)
        return TKA_ENOENT;
    /* Back to a checkpoint or genesis AUM, whose state needs no parent. */
    for (;;) {
        const struct tka_entry *e = &s->e[cur];
        path[n++] = cur;
        if (e->kind == TKA_AUM_CHECKPOINT) {
            rc = load(s, cur, &aum);
            if (!rc)
                rc = tka_aum_state(&aum, out);
            if (rc)
                return rc;
            out->last = e->hash;
            out->has_last = 1;
            break;
        }
        if (!e->has_parent) {
            if (e->kind != TKA_AUM_NOOP && e->kind != TKA_AUM_ADD_KEY)
                return TKA_EINVAL;
            memset(out, 0, sizeof *out);
            rc = load_committed(s, cur, &aum, &v);
            if (!rc)
                rc = tka_state_apply(out, v);
            if (rc)
                return rc;
            break;
        }
        if (n == TKA_MAX_AUMS)
            return TKA_ELIMIT_AUMS;
        cur = tka_store_find(s, &e->parent);
        if (cur < 0)
            return TKA_ENOENT;
    }
    for (int i = n - 2; i >= 0 && !rc; i--) {
        rc = load_committed(s, path[i], &aum, &v);
        if (!rc)
            rc = tka_state_apply(out, v);
    }
    return rc;
}

/* What pick returns when it has no child's index. */
enum {
    PICK_NONE = -1,       /* parent has no child */
    PICK_LOAD_FAILED = -2 /* a child could not be read from the store */
};

/* pickNextAUM: the child with the most signature weight, then a RemoveKey, then the
 * lowest hash. */
static int pick(struct tka_store *s, const struct tka_state *state, const struct tka_hash *parent,
                struct tka_aum *scratch)
{
    int best = PICK_NONE;
    uint64_t best_weight = 0;
    for (unsigned i = 0; i < s->n; i++) {
        const struct tka_entry *e = &s->e[i];
        if (!e->has_parent || !tka_hash_equal(&e->parent, parent))
            continue;
        if (load(s, (int)i, scratch))
            return PICK_LOAD_FAILED;
        uint64_t w = tka_aum_weight(scratch, state);
        int better = best < 0 || w > best_weight;
        if (best >= 0 && w == best_weight) {
            int remove = e->kind == TKA_AUM_REMOVE_KEY;
            int best_remove = s->e[best].kind == TKA_AUM_REMOVE_KEY;
            better = remove != best_remove ? remove : memcmp(e->hash.b, s->e[best].hash.b, 32) < 0;
        }
        if (better) {
            best = (int)i;
            best_weight = w;
        }
    }
    return best;
}

int tka_fast_forward(struct tka_store *s, struct tka_state *state, tka_done_fn *done, void *ctx,
                     struct tka_hash *head)
{
    int cur = state->has_last ? tka_store_find(s, &state->last) : -1;
    if (cur < 0)
        return state->has_last ? TKA_ENOENT : TKA_EINVAL;
    struct tka_aum aum;
    for (int i = 0; i < MAX_ITER; i++) {
        *head = s->e[cur].hash;
        if (done && done(ctx, head))
            return 0;
        int next = pick(s, state, head, &aum), rc = 0;
        if (next >= 0) {
            struct tka_verified v;
            rc = load_committed(s, next, &aum, &v);
            if (!rc)
                rc = tka_state_apply(state, v);
        }
        if (next < 0)
            return next == PICK_NONE ? 0 : TKA_EIO;
        if (rc)
            return rc;
        cur = next;
    }
    return TKA_EINVAL; /* the reference's iteration limit */
}

/* The oldest AUM reachable from head h, and whether the walk passed hint. */
static int oldest_of(const struct tka_store *s, int h, const struct tka_hash *hint, int *through)
{
    int cur = h, p;
    *through = 0;
    for (int i = 0; s->e[cur].has_parent && (p = tka_store_find(s, &s->e[cur].parent)) >= 0; i++) {
        if (i >= MAX_ITER)
            return -1;
        cur = p;
        *through |= hint && tka_hash_equal(&s->e[cur].hash, hint);
    }
    return cur;
}

/* computeActiveChain: the oldest AUM shared by every head, or the one a previous run used
 * when the store holds distinct chains; then forward to the primary head, walking in the
 * caller's state. a changes only on success. */
static int active_chain(struct tka_authority *a, struct tka_store *s, const struct tka_hash *hint,
                        struct tka_state *state)
{
    int oldest = -1, distinct = 0, chosen = -1;
    for (unsigned h = 0; h < s->n; h++) {
        int is_head = 1, through;
        for (unsigned c = 0; c < s->n && is_head; c++)
            is_head = !s->e[c].has_parent || !tka_hash_equal(&s->e[c].parent, &s->e[h].hash);
        if (!is_head)
            continue;
        int cur = oldest_of(s, (int)h, hint, &through);
        if (cur < 0)
            return TKA_EINVAL; /* the reference's iteration limit */
        distinct |= oldest >= 0 && cur != oldest;
        oldest = cur;
        if (through)
            chosen = cur;
    }
    if (distinct)
        oldest = chosen;
    if (oldest < 0)
        return TKA_EINVAL; /* empty store, or distinct chains and no hint */
    struct tka_hash head;
    int rc = tka_state_at(s, &s->e[oldest].hash, state);
    if (!rc)
        rc = tka_fast_forward(s, state, NULL, NULL, &head);
    if (rc)
        return rc;
    a->state = *state;
    a->head = head;
    a->oldest = s->e[oldest].hash;
    return 0;
}

int tka_open(struct tka_authority *a, struct tka_store *s)
{
    struct tka_hash hint;
    struct tka_state state;
    int rc = tka_store_ancestor(s, &hint);
    if (rc && rc != TKA_ENOENT)
        return rc;
    return active_chain(a, s, rc ? NULL : &hint, &state);
}

int tka_bootstrap(struct tka_authority *a, struct tka_store *s, const struct tka_aum *genesis)
{
    struct tka_hash hash;
    struct tka_verified checked;
    struct tka_state state;
    if (s->n || genesis->kind != TKA_AUM_CHECKPOINT || genesis->state.nil)
        return TKA_EINVAL;
    int rc = tka_aum_state(genesis, &state);
    if (!rc)
        rc = tka_aum_verify(genesis, &state, &checked);
    if (!rc)
        rc = tka_store_commit(s, checked);
    tka_aum_hash(genesis, &hash);
    if (!rc)
        rc = tka_store_set_ancestor(s, &hash);
    return rc ? rc : tka_open(a, s);
}

/* The state at parent into out, when the current inform cannot use its cached state. */
static int state_for(const struct tka_authority *a, struct tka_store *s,
                     const struct tka_hash *parent, struct tka_state *out)
{
    if (tka_hash_equal(&a->head, parent)) {
        *out = a->state;
        return 0;
    }
    return tka_state_at(s, parent, out);
}

/* An update inform verified: its index in the batch and its hash. */
struct verified_update {
    unsigned i;
    struct tka_hash hash;
};

/* Update u->i read again into update, trusted because its hash is that of the update
 * verified as u; TKA_EINVAL when the provider gives none or different bytes. */
static int reread_verified(tka_next_aum *next, void *ctx, const struct verified_update *u,
                           struct tka_aum *update, struct tka_verified *out)
{
    struct tka_hash hash;
    if (!next(ctx, u->i, update))
        return TKA_EINVAL;
    tka_aum_hash(update, &hash);
    if (!tka_hash_equal(&hash, &u->hash))
        return TKA_EINVAL;
    out->a = update;
    return 0;
}

int tka_inform(struct tka_authority *a, struct tka_store *s, tka_next_aum *next, void *ctx)
{
    struct tka_hash hash, parent, prev;
    struct tka_aum update;
    struct tka_state state;
    struct tka_verified v;
    struct verified_update todo[TKA_MAX_AUMS];
    int head_chain = 1, rc = 0;
    unsigned i = 0, ntodo = 0;
    size_t bytes = 0;
    int cached = 0;
    prev = a->head;
    for (; !rc && next(ctx, i, &update); i++) {
        tka_aum_hash(&update, &hash);
        if (tka_store_find(s, &hash) >= 0) {
            head_chain = 0;
            continue;
        }
        if (!tka_aum_parent(&update, &parent))
            return TKA_EINVAL;
        if (ntodo == TKA_MAX_AUMS)
            return TKA_ELIMIT_AUMS;
        if (!cached || !tka_hash_equal(&state.last, &parent))
            rc = state_for(a, s, &parent, &state);
        if (!rc)
            rc = tka_aum_verify(&update, &state, &v);
        if (!rc)
            rc = tka_state_apply(&state, v);
        if (rc)
            return rc;
        cached = 1;
        head_chain &= tka_hash_equal(&parent, &prev);
        prev = hash;
        todo[ntodo].i = i;
        todo[ntodo++].hash = hash;
        bytes += update.len;
    }
    if (!i)
        return TKA_EINVAL;                /* inform called with nothing */
    rc = tka_store_room(s, ntodo, bytes); /* nothing is stored unless all of it fits */
    for (unsigned j = 0; !rc && j < ntodo; j++) {
        rc = reread_verified(next, ctx, &todo[j], &update, &v);
        if (!rc)
            rc = tka_store_commit(s, v);
    }
    if (rc)
        return rc;
    if (head_chain && ntodo) {
        a->head = prev;
        a->state = state;
        return 0;
    }
    struct tka_hash hint = a->oldest;
    return active_chain(a, s, &hint, &state);
}

/* findParentForRewrite: back from the head to the newest AUM whose state trusts none of the
 * revoked keys and does trust ours, stopping at the oldest AUM of the active chain or a
 * genesis. Each state is recomputed from storage, as computeStateAt does. */
int tka_rewrite_parent(const struct tka_authority *a, struct tka_store *s,
                       const struct tka_revoke *r, struct tka_hash *out)
{
    struct tka_state state;
    *out = a->head;
    for (int i = 0; !tka_hash_equal(out, &a->oldest); i++) {
        int at = tka_store_find(s, out), rc;
        if (at < 0 || i >= MAX_ITER)
            return at < 0 ? TKA_ENOENT : TKA_EINVAL;
        rc = tka_state_at(s, out, &state);
        if (rc)
            return rc;
        if (!tka_revoked(&state, r) && tka_state_key(&state, r->our->b, 32) >= 0)
            break;
        if (!s->e[at].has_parent)
            break;
        *out = s->e[at].parent;
    }
    return 0;
}
