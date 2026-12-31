#define _POSIX_C_SOURCE 200809L
/* Tailnet lock probes: AUM decoding and hashes, node key signatures, authority state
 * after sequences of updates, retroactive revocations of keys on such chains, compaction of
 * their store, and the JSON forms of AUMs and signatures, against tka/.
 * Input over one of our bounds (tka_over_limit) that the reference accepts answers "limit", or
 * validity 2 in tka_aum. */
#include "probe_tka.h"
#include "base/bytes.h"
#include "base/fmt.h"
#include "base/key.h"
#include "crypto/crypto.h"
#include "proto/json_write.h"
#include "tka/tka.h"
#include "tka/tka_authority.h"
#include "tka/tka_json.h"
#include "tka/tka_sign.h"
#include "tka/tka_store.h"
#include <string.h>
#include <time.h>
#include <unistd.h>

static struct tka_state state;
static uint8_t out[8 * TKA_AUM_MAX];

/* hex: an AUM. Reply: its canonical bytes, Hash, SigHash and whether StaticValidate passes. */
void probe_tka_aum(const struct probe_req *r)
{
    size_t n;
    const uint8_t *p = probe_field(r, "hex", &n);
    int rc = p ? tka_aum_load(&probe_aum, p, n) : TKA_EINVAL;
    if (rc) {
        probe_tka_err(rc, "invalid");
        return;
    }
    struct tka_hash hash;
    memcpy(out, probe_aum.raw, probe_aum.len);
    tka_aum_hash(&probe_aum, &hash);
    memcpy(out + probe_aum.len, hash.b, sizeof hash.b);
    tka_aum_sighash(&probe_aum, out + probe_aum.len + 32);
    rc = tka_aum_validate(&probe_aum);
    out[probe_aum.len + 64] = tka_over_limit(rc) ? 2 : !rc;
    probe_hex(out, probe_aum.len + 65);
}

/* genesis: a checkpoint AUM; node: a node key; sig: a MarshaledSignature. Reply: whether
 * it authorizes the key, then the rotation details. */
void probe_tka_sig(const struct probe_req *r)
{
    size_t gn, kn, sn;
    const uint8_t *g = probe_field(r, "genesis", &gn), *k = probe_field(r, "node", &kn),
                  *sig = probe_field(r, "sig", &sn);
    struct tka_rotation d;
    if (!g || !k || kn != 32 || !sig || tka_aum_load(&probe_aum, g, gn) ||
        tka_aum_state(&probe_aum, &state)) {
        probe_err("invalid");
        return;
    }
    size_t len = 0;
    out[len++] = !tka_node_key_authorized(&state, KEY_AT(struct node_public, k), sig, sn, &d);
    if (out[0] && d.rotation) {
        out[len++] = d.nprev;
        memcpy(out + len, d.prev, 32u * d.nprev);
        len += 32u * d.nprev;
        out[len++] = d.initial_direct;
        out[len++] = d.wrapping_len;
        memcpy(out + len, d.wrapping, d.wrapping_len);
        len += d.wrapping_len;
    }
    probe_hex(out, len);
}

/* sig: a MarshaledSignature. Reply: the tka.NodeKeySignature as encoding/json writes it. */
void probe_tka_nks_json(const struct probe_req *r)
{
    struct json_w w;
    size_t n;
    const uint8_t *p = probe_field(r, "sig", &n);
    json_w_init(&w, (char *)out, sizeof out);
    tka_nks_json(&w, p, n);
    probe_hex(out, w.len);
}

/* aum: an AUM. Reply: the AUM as encoding/json writes tka.AUM, a newline and its
 * tslockjsonv1.LogMessage. */
void probe_tka_aum_json(const struct probe_req *r)
{
    size_t n;
    const uint8_t *p = probe_field(r, "aum", &n);
    int rc = p ? tka_aum_load(&probe_aum, p, n) : TKA_EINVAL;
    if (rc) {
        probe_tka_err(rc, "invalid");
        return;
    }
    struct json_w w;
    json_w_init(&w, (char *)out, sizeof out);
    tka_aum_json(&w, &probe_aum);
    size_t len = w.len;
    out[len++] = '\n';
    json_w_init(&w, (char *)out + len, sizeof out - len);
    tka_aum_json_v1(&w, &probe_aum);
    if (w.overflow)
        probe_err("overflow");
    else
        probe_hex(out, len + w.len);
}

static size_t put_summary(size_t len)
{
    struct tka_offer offer;
    memcpy(out + len, probe_authority.head.b, 32);
    len += 32;
    out[len++] = probe_authority.state.nkeys;
    for (unsigned i = 0; i < probe_authority.state.nkeys; i++) {
        const struct tka_key *k = &probe_authority.state.keys[i];
        memcpy(out + len, k->pub, 32);
        put_be64(out + len + 32, k->votes);
        len += 40;
    }
    if (tka_sync_offer(&probe_authority, &probe_store, &offer))
        return len;
    out[len++] = (uint8_t)offer.n;
    memcpy(out + len, offer.ancestors, 32u * offer.n);
    return len + 32u * offer.n;
}
/* genesis (a checkpoint AUM) and batches (u16 count, then u16 length and bytes per batch)
 * into the authority, its store in memory or emptied directory dir; each batch's Inform
 * result into out. The length written, or -1 after replying. */
static long replay(const struct probe_req *r, const char *dir)
{
    size_t gn, bn, len = 0;
    const uint8_t *g = probe_field(r, "genesis", &gn), *b = probe_field(r, "batches", &bn);
    int rc = !g || !b || bn < 2 ? TKA_EINVAL : probe_store_open(dir);
    if (!rc && dir)
        rc = tka_store_remove_all(&probe_store);
    if (!rc)
        rc = tka_aum_load(&probe_aum, g, gn);
    if (!rc)
        rc = tka_bootstrap(&probe_authority, &probe_store, &probe_aum);
    if (rc) {
        probe_tka_err(rc, "invalid");
        return -1;
    }
    size_t at = 2;
    for (size_t i = 0; i < be16(b); i++) {
        size_t n = at + 2 <= bn ? be16(b + at) : (size_t)-1;
        if (n > bn - at - 2) {
            probe_err("invalid");
            return -1;
        }
        struct probe_batch batch = {b + at + 2, n};
        rc = tka_inform(&probe_authority, &probe_store, probe_batch_next, &batch);
        if (tka_over_limit(rc)) {
            probe_tka_err(rc, "invalid");
            return -1;
        }
        out[len++] = rc == 0;
        at += 2 + n;
    }
    return (long)len;
}

/* genesis and batches. Reply: Inform's result per batch, the head, trusted keys and votes
 * and sync offer, and the head after reopening the store. */
void probe_tka_state(const struct probe_req *r)
{
    long len = replay(r, NULL);
    if (len < 0)
        return;
    len = (long)put_summary((size_t)len);
    static struct tka_authority reopened;
    int rc = tka_open(&reopened, &probe_store);
    memcpy(out + len, rc ? (const uint8_t[32]){0} : reopened.head.b, 32);
    probe_hex(out, (size_t)len + 32);
}

/* The ids field (each a length byte, 0xff for nil, then the bytes) as CBOR byte strings. */
static size_t key_ids(const struct probe_req *r, uint8_t *cbor, size_t cap, unsigned *count)
{
    size_t n, len = 0;
    const uint8_t *p = probe_field(r, "ids", &n);
    *count = 0;
    for (size_t at = 0; p && at < n && len + 3 + 255 <= cap; (*count)++) {
        size_t l = p[at] == 0xff ? 0 : p[at];
        if (p[at] == 0xff)
            cbor[len++] = 0xf6;
        else if (l < 24)
            cbor[len++] = (uint8_t)(0x40 | l);
        else {
            cbor[len++] = 0x58;
            cbor[len++] = (uint8_t)l;
        }
        if (at + 1 + l > n)
            break;
        memcpy(cbor + len, p + at + 1, l);
        len += l;
        at += 1 + l;
    }
    return len;
}

/* genesis and batches as tka_state; seed: our key; ids: the KeyIDs to revoke; fork: the AUM
 * to fork from (all zero: found); cosign: a second key's seed. Reply: the revocation signed
 * by our key, then co-signed, or the reference's error text. */
void probe_tka_revoke(const struct probe_req *r)
{
    static uint8_t ids[4096];
    static const uint8_t zero[32];
    struct tka_signer ours, second;
    char err[TKA_ERR_MAX];
    size_t n;
    if (replay(r, NULL) < 0)
        return;
    const uint8_t *fork = probe_field(r, "fork", &n);
    struct tka_hash from = {{0}};
    if (fork && n == 32)
        memcpy(from.b, fork, sizeof from.b);
    struct tka_revoke rv = {.ids = ids,
                            .fork = fork && n == 32 && memcmp(fork, zero, 32) ? &from : NULL};
    probe_signer(r, "seed", &ours);
    rv.our = &ours.pub;
    rv.ids_len = key_ids(r, ids, sizeof ids, &rv.nids);
    int rc = tka_revocation(&probe_aum, &probe_store, &probe_authority, &rv, err);
    if (!rc)
        rc = tka_aum_sign(&probe_aum, &ours);
    if (!rc && probe_field(r, "cosign", &n)) {
        probe_signer(r, "cosign", &second);
        if (tka_aum_signed_by(&probe_aum, &second.pub)) {
            probe_err("this node has already signed this recovery AUM");
            return;
        }
        rc = tka_aum_sign(&probe_aum, &second);
    }
    if (rc)
        probe_err(tka_over_limit(rc) ? "limit" : err);
    else
        probe_hex(probe_aum.raw, probe_aum.len);
}

/* The directory store's scratch directory: next to this executable, in the build tree. */
static const char *scratch_dir(void)
{
    static char dir[256];
    if (*dir)
        return dir;
    ssize_t n = readlink("/proc/self/exe", dir, sizeof dir - 32);
    char *slash = NULL;
    if (n > 0) {
        dir[n] = 0;
        slash = strrchr(dir, '/');
    }
    if (!slash) {
        *dir = 0;
        return NULL;
    }
    fmt(slash + 1, 32, "tka-compact-%d", (int)getpid());
    return dir;
}

/* One compaction: ages (a hash and its age in seconds, u32, per AUM), each later seconds
 * older, at now. */
struct pass {
    const uint8_t *ages;
    size_t n;
    uint32_t later;
    unsigned min_chain;
    int64_t min_age, now;
};
/* Compacts as p says and appends at out + len whether Compact failed; after success, the
 * last active ancestor, whether each AUM of ages is still stored, the head, keys and sync
 * offer, and the head after reopening the store, a directory store from its files. The
 * length written. */
/* The index entry of the AUM hash at p, 32 bytes of the request. */
static int find_at(const uint8_t *p)
{
    struct tka_hash hash;
    memcpy(hash.b, p, sizeof hash.b);
    return tka_store_find(&probe_store, &hash);
}

static size_t compact_once(const struct pass *p, size_t len)
{
    static struct tka_authority reopened;
    char dir[sizeof probe_store.dir];
    for (size_t at = 0; at + 36 <= p->n; at += 36) {
        int i = find_at(p->ages + at);
        if (i >= 0)
            probe_store.e[i].created =
                (uint32_t)(p->now - (int64_t)be32(p->ages + at + 32) - p->later);
    }
    int rc = tka_compact(&probe_authority, &probe_store, p->min_chain, p->min_age, p->now);
    out[len++] = rc != 0;
    if (rc)
        return len;
    struct tka_hash ancestor = {{0}};
    (void)tka_store_ancestor(&probe_store, &ancestor);
    memcpy(out + len, ancestor.b, 32);
    len += 32;
    for (size_t at = 0; at + 36 <= p->n; at += 36)
        out[len++] = find_at(p->ages + at) >= 0;
    len = put_summary(len);
    memcpy(dir, probe_store.dir, sizeof dir);
    rc = *dir ? tka_store_open(&probe_store, dir, NULL, 0) : 0;
    if (!rc)
        rc = tka_open(&reopened, &probe_store);
    memcpy(out + len, rc ? (const uint8_t[32]){0} : reopened.head.b, 32);
    return len + 32;
}

/* genesis and batches as tka_state; ages for each AUM the chain made; chain: MinChain (u16);
 * age: MinAge in seconds (u32); again: a second compaction's later (u32) and MinChain (u16);
 * dir: a directory store. Reply: Inform's result per batch, then compact_once's for the
 * compaction and, after it succeeded, the second. */
void probe_tka_compact(const struct probe_req *r)
{
    size_t an, cn, mn, gn, dn;
    const uint8_t *ages = probe_field(r, "ages", &an), *chain = probe_field(r, "chain", &cn);
    const uint8_t *min_age = probe_field(r, "age", &mn), *again = probe_field(r, "again", &gn);
    const char *dir = probe_field(r, "dir", &dn) ? scratch_dir() : NULL;
    int valid = ages && chain && cn == 2 && min_age && mn == 4 && (!again || gn == 6) &&
        (dir || !probe_field(r, "dir", &dn));
    long replayed = valid ? replay(r, dir) : -2;
    if (replayed == -2)
        probe_err("invalid");
    if (replayed < 0)
        return;
    struct pass p = {
        ages, an, 0, (unsigned)be16(chain), (int64_t)be32(min_age), (int64_t)time(NULL)};
    size_t len = compact_once(&p, (size_t)replayed);
    if (again && !out[replayed]) {
        p.later = (uint32_t)be32(again);
        p.min_chain = (unsigned)be16(again + 4);
        len = compact_once(&p, len);
    }
    if (dir)
        (void)tka_store_remove_all(&probe_store);
    probe_hex(out, len);
}
