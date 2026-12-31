/* Synchronization offers and the AUMs a remote is missing, as tka/sync.go.
 * Ported from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "tka/tka.h"
#include "tka/tka_authority.h"
#include "tka/tka_internal.h"
#include "tka/tka_store.h"
#include <stddef.h>
#include <stdint.h>

enum {
    MAX_HEAD_ITER = 1000 /* maxSyncHeadIntersectionIter */
};
int tka_sync_offer(const struct tka_authority *a, struct tka_store *s, struct tka_offer *out)
{
    struct tka_hash curs = a->head;
    out->head = a->head;
    out->n = 0;
    /* Every checkpoint helps the remote find a recent head intersection. */
    for (int i = 0; i < MAX_HEAD_ITER; i++) {
        int e = tka_store_find(s, &curs);
        if (e < 0 || tka_hash_equal(&s->e[e].hash, &a->oldest))
            break;
        if (s->e[e].kind == TKA_AUM_CHECKPOINT) {
            if (out->n == TKA_MAX_OFFER - 1)
                return TKA_ELIMIT_OFFER;
            out->ancestors[out->n++] = curs;
        }
        if (s->e[e].has_parent)
            curs = s->e[e].parent;
    }
    out->ancestors[out->n++] = a->oldest;
    return 0;
}

static int is_hash(void *ctx, const struct tka_hash *hash)
{
    return tka_hash_equal(ctx, hash);
}

/* computeSyncIntersection: where our chain meets the remote's. Sets *from to the AUM after
 * which the remote is missing ours; 1 when up to date. walk is the caller's scratch. */
static int intersection(struct tka_store *s, const struct tka_offer *local,
                        const struct tka_offer *remote, struct tka_hash *from,
                        struct tka_state *walk)
{
    struct tka_hash curs, end;
    if (tka_hash_equal(&remote->head, &local->head))
        return 1;
    /* Head intersection: the remote's head is an ancestor of ours. */
    if (tka_store_find(s, &remote->head) >= 0) {
        curs = local->head;
        for (int i = 0; i < MAX_HEAD_ITER; i++) {
            int e = tka_store_find(s, &curs);
            if (e < 0)
                break;
            if (tka_hash_equal(&curs, &remote->head)) {
                *from = curs;
                return 0;
            }
            curs = s->e[e].parent;
        }
    }
    /* Tail intersection: a remote ancestor from which our head is reachable. */
    for (unsigned i = 0; i < remote->n; i++) {
        int rc = tka_state_at(s, &remote->ancestors[i], walk);
        if (rc == TKA_ENOENT)
            continue;
        if (!rc)
            rc = tka_fast_forward(s, walk, is_hash, (void *)&local->head, &end);
        if (rc)
            return rc;
        if (tka_hash_equal(&end, &local->head)) {
            *from = remote->ancestors[i];
            return 0;
        }
    }
    return TKA_EINVAL; /* no intersection */
}

/* The walk's emit callback: each AUM after from, read into aum and handed to each. */
struct missing {
    struct tka_store *s;
    const struct tka_hash *from;
    tka_each_aum *each;
    void *ctx;
    struct tka_aum *aum;
    int rc;
};
static int emit(void *ctx, const struct tka_hash *hash)
{
    struct missing *m = ctx;
    if (tka_hash_equal(hash, m->from))
        return 0;
    m->rc = tka_store_get(m->s, hash, m->aum);
    if (!m->rc && m->each(m->ctx, m->aum))
        m->rc = TKA_ELIMIT; /* the caller's output is full; it names its own bound */
    return m->rc != 0;
}

int tka_missing_aums(const struct tka_authority *a, struct tka_store *s,
                     const struct tka_offer *remote, tka_each_aum *each, void *ctx)
{
    struct tka_hash from, head;
    struct tka_offer local;
    struct tka_state walk;
    struct tka_aum aum;
    int rc = tka_sync_offer(a, s, &local);
    if (!rc)
        rc = intersection(s, &local, remote, &from, &walk);
    if (rc)
        return rc == 1 ? 0 : rc;
    rc = tka_state_at(s, &from, &walk);
    if (rc)
        return rc;
    struct missing m = {s, &from, each, ctx, &aum, 0};
    rc = tka_fast_forward(s, &walk, emit, &m, &head);
    return m.rc ? m.rc : rc;
}
