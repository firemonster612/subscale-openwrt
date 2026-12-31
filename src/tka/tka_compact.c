/* Store compaction, as Compact and its helpers in tka/tailchonk.go. An AUM is kept when it
 * is younger than the minimum age, within the minimum chain of the head or on the way back
 * from there to a checkpoint old enough to compact to, a descendant of a kept AUM, or on the
 * way back from a kept AUM to that checkpoint; the rest are purged, and the checkpoint
 * becomes the last active ancestor. Works on the store's index of hashes, parents, kinds and
 * commit times; no AUM is read.
 * Ported from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "tka/tka.h"
#include "tka/tka_authority.h"
#include "tka/tka_internal.h"
#include "tka/tka_store.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* retainState, per index entry. */
enum {
    ACTIVE = 1,     /* on the active chain, from the head to the compaction target */
    YOUNG = 2,      /* younger than the minimum age */
    LEAF = 4,       /* a kept AUM or a descendant of one */
    ANCESTOR = 8,   /* between a kept AUM and the compaction target */
    CANDIDATE = 16, /* on the active chain before the target */
    RETAIN = ACTIVE | YOUNG | LEAF | ANCESTOR
};

/* The index by position: each entry's stored parent (-1 for a genesis AUM or a parent the
 * store lacks) and its retainState. TKA_MAX_AUMS fits a uint8_t position. */
struct walk {
    struct tka_store *s;
    int16_t parent[TKA_MAX_AUMS];
    uint8_t verdict[TKA_MAX_AUMS];
};

/* markActiveChain: the head's min_chain AUMs, then back to a checkpoint that is old enough
 * or a genesis; the AUMs before it become candidates. The checkpoint, or the end of a
 * shorter chain, into *target. 0, or TKA_EINVAL where the reference finds no target. */
static int mark_active(struct walk *w, int head, unsigned min_chain, int *target)
{
    const struct tka_entry *e = w->s->e;
    int x = head;
    for (unsigned i = 0; i < min_chain; i++) {
        w->verdict[x] |= ACTIVE;
        if (w->parent[x] < 0) { /* the chain we store is not long enough to truncate */
            *target = x;
            return 0;
        }
        x = w->parent[x];
    }
    for (;;) {
        w->verdict[x] |= ACTIVE;
        if (e[x].kind == TKA_AUM_CHECKPOINT) {
            *target = x;
            if (!(w->verdict[x] & YOUNG) || !e[x].has_parent)
                break;
        }
        if (w->parent[x] < 0)
            return TKA_EINVAL;
        x = w->parent[x];
    }
    while (w->parent[x] >= 0) {
        x = w->parent[x];
        w->verdict[x] |= CANDIDATE;
    }
    return 0;
}

/* markDescendantAUMs: every descendant of a kept AUM. */
static void mark_descendants(struct walk *w)
{
    unsigned n = w->s->n;
    int changed = 1;
    for (unsigned i = 0; i < n; i++)
        w->verdict[i] |= w->verdict[i] & RETAIN ? LEAF : 0;
    while (changed) {
        changed = 0;
        for (unsigned i = 0; i < n; i++) {
            int p = w->parent[i];
            if (p >= 0 && (w->verdict[p] & LEAF) && !(w->verdict[i] & LEAF)) {
                w->verdict[i] |= LEAF;
                changed = 1;
            }
        }
    }
}

/* The active chain forward from candidate x: its one candidate child that is not active,
 * and so on, kept as ancestors. */
static void keep_forward(struct walk *w, int x)
{
    for (int found = 1; found;) {
        found = 0;
        for (unsigned i = 0; i < w->s->n && !found; i++)
            if (w->parent[i] == x && (w->verdict[i] & (CANDIDATE | ACTIVE)) == CANDIDATE) {
                w->verdict[i] |= ANCESTOR;
                x = (int)i;
                found = 1;
            }
    }
}

/* markAncestorIntersectionAUMs: back from every kept AUM, a level at a time, until a kept
 * one; meeting the active chain before *target moves the target there, and then back to a
 * checkpoint. 0, or TKA_EINVAL at a genesis or a parent the store lacks. */
static int mark_intersection(struct walk *w, int *target)
{
    uint8_t scan[TKA_MAX_AUMS], next[TKA_MAX_AUMS];
    unsigned ns = 0, n = w->s->n;
    int moved = 0;
    for (unsigned i = 0; i < n; i++)
        if ((w->verdict[i] & RETAIN) && (int)i != *target)
            scan[ns++] = (uint8_t)i;
    while (ns) {
        unsigned nn = 0;
        for (unsigned k = 0; k < ns; k++) {
            int h = scan[k], p = w->parent[h];
            if (w->verdict[h] & ANCESTOR)
                continue;
            w->verdict[h] |= ANCESTOR;
            if (p < 0)
                return TKA_EINVAL;
            if (w->verdict[p] & RETAIN)
                continue;
            if (w->verdict[p] & CANDIDATE) { /* met the active chain before the target */
                *target = p;
                moved = 1;
                w->verdict[p] |= ANCESTOR;
                keep_forward(w, p);
            }
            next[nn++] = (uint8_t)p;
        }
        memcpy(scan, next, nn);
        ns = nn;
    }
    for (int x = *target; moved; x = w->parent[x]) {
        w->verdict[x] |= ACTIVE;
        if (w->s->e[x].kind == TKA_AUM_CHECKPOINT) {
            *target = x;
            break;
        }
        if (w->parent[x] < 0)
            return TKA_EINVAL;
    }
    return 0;
}

/* PurgeAUMs of every AUM not retained, deepest first, so each is purged before its parent.
 * After any prefix of the pass, then, a live AUM whose parent is gone is one compaction
 * keeps: a walk back from a head ends where it ended before the pass (the chain below the
 * target still whole) or at the target, never at an AUM between them, and tka_open finds
 * the same head and state whether the pass stops there (a kill, a failed write) or
 * completes. The reference's FS.PurgeAUMs goes in map order and can stop below the target. */
static int purge(struct walk *w)
{
    struct tka_store *s = w->s;
    uint8_t depth[TKA_MAX_AUMS];
    for (unsigned i = 0; i < s->n; i++) {
        depth[i] = 0;
        for (int p = w->parent[i]; p >= 0; p = w->parent[p])
            depth[i]++;
    }
    for (int d = TKA_MAX_AUMS - 1; d >= 0; d--)
        for (unsigned i = s->n; i-- > 0;) { /* from the end: a purge moves later entries */
            if ((w->verdict[i] & RETAIN) || depth[i] != d)
                continue;
            int rc = tka_store_purge(s, i);
            if (rc)
                return rc;
            memmove(w->verdict + i, w->verdict + i + 1, s->n - i);
            memmove(depth + i, depth + i + 1, s->n - i);
        }
    return 0;
}

int tka_compact(struct tka_authority *a, struct tka_store *s, unsigned min_chain, int64_t min_age,
                int64_t now)
{
    struct walk w = {.s = s};
    struct tka_hash ancestor;
    int head = tka_store_find(s, &a->head), target = -1, rc;
    if (!min_chain || !min_age || head < 0)
        return TKA_EINVAL;
    for (unsigned i = 0; i < s->n; i++) { /* markYoungAUMs */
        w.parent[i] = (int16_t)(s->e[i].has_parent ? tka_store_find(s, &s->e[i].parent) : -1);
        w.verdict[i] = (int64_t)s->e[i].created > now - min_age ? YOUNG : 0;
    }
    rc = mark_active(&w, head, min_chain, &target);
    if (!rc) {
        mark_descendants(&w);
        rc = mark_intersection(&w, &target);
    }
    if (rc)
        return rc;
    ancestor = s->e[target].hash;
    rc = tka_store_set_ancestor(s, &ancestor);
    if (rc)
        return rc;
    rc = purge(&w);
    if (!rc)
        a->oldest = ancestor;
    else /* the index holds what is left on disk; the oldest AUM is the one opening finds */
        (void)tka_open(a, s);
    return rc;
}
