/* Tailnet lock fails closed when one of our bounds keeps the authority from being built or
 * brought up to date: every peer is dropped, and the health and tka/status say which bound,
 * until a later sync succeeds (unit_ipn_tka_bound covers a sync over the store's bound).
 * Other bootstrap failures publish peers unfiltered, as the reference does. Of rotations
 * from one wrapping key, only the longest unique chain is kept. c2n's log keeps
 * the newest messages that fit its body. Control's RPCs are answered here (--wrap:
 * WRAP_unit_ipn_tka in mk/unit.mk). */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/scratch.h"
#include "../tka/tka_fixture.h"
#include "base/fmt.h"
#include "base/key.h"
#include "control/control.h"
#include "ipn/ipn_internal.h"
#include "ipn/ipn_tka_internal.h"
#include "ipn_profile_fixture.h"
#include "ipn_tka_fake.h"
#include "netmap/netmap.h"
#include "proto/json.h"
#include "proto/json_write.h"
#include "tka/tka.h"
#include "tka/tka_sign.h"
#include <string.h>

static struct tka_fixture_aum genesis, first_aum, second_aum;
static struct tka_aum aum;
static char json[24 * 1024];

static void hash_of(const struct tka_fixture_aum *w, char text[TKA_HASH_TEXT])
{
    struct tka_hash hash;
    tka_fixture_load(&aum, w, &hash);
    tka_hash_text(text, &hash);
}

static const char blocked[] = "Tailnet Lock is blocking every peer: this client's limit on ";
/* Whether the health says, word for word, that every peer is blocked by limit. */
static int blocked_by(const char *limit)
{
    char want[160];
    fmt(want, sizeof want, "%s%s was exceeded", blocked, limit);
    return ipn_tka_fail_closed() && !strcmp(ipn_tka_fail_closed(), want) && health_has(want);
}
#define FAIL_CLOSED_KEYS \
    "\"FailClosed\":\"Tailnet Lock is blocking every peer: this client's limit on " TKA_LIMIT_KEYS

/* tka/status as compact JSON; the profile has a tailnet-lock key. */
static const char *status(void)
{
    static char text[32768]; /* 63 trusted keys */
    struct json_w w;
    json_w_init(&w, text, sizeof text - 1);
    ipn_tka_status(&w);
    CHECK(!w.overflow);
    text[w.len] = 0;
    return text;
}
/* Whether tka/status shows the authority at head, an AUMHash as encoding/json writes it. */
static int status_head_is(const struct tka_hash *head)
{
    char want[16 + 4 * sizeof head->b];
    size_t n = fmt(want, sizeof want, "\"Head\":[");
    for (unsigned i = 0; i < sizeof head->b; i++)
        n += fmt(want + n, sizeof want - n, "%s%u", i ? "," : "", head->b[i]);
    fmt(want + n, sizeof want - n, "]");
    return strstr(status(), want) != NULL;
}

static void bootstrap(void)
{
    answer_bootstrap(&genesis);
}

static void bootstrap_limits(const char *head)
{
    static const char malformed[] = "{\"GenesisAUM\":\"AAAA\"}";
    /* A genesis that does not decode fails as in the reference: peers are not held back. */
    CHECK(publish_peers(head, 2) == 0);
    answer("/machine/tka/bootstrap", malformed);
    CHECK(!ipn_tka_fail_closed() && !health_has(blocked) && refiltered() == 2);
    /* 65 trusted keys: the reference would bootstrap and filter; we drop every peer. */
    tka_fixture_genesis(&genesis, TKA_MAX_KEYS + 1);
    CHECK(publish_peers(head, 2) == 2);
    bootstrap();
    CHECK(refiltered() == 0 && blocked_by(TKA_LIMIT_KEYS));
    /* Status reads enabled and never signed, with no authority to show, and says why. */
    const char *s = status();
    CHECK(strstr(s, "\"Enabled\":true,\"Head\":null") && strstr(s, "\"NodeKeySigned\":false"));
    CHECK(strstr(s, "\"TrustedKeys\":null") && strstr(s, FAIL_CLOSED_KEYS));
    /* A later failure the reference shares does not reopen the tailnet. */
    CHECK(publish_peers(head, 2) == 0);
    answer("/machine/tka/bootstrap", malformed);
    CHECK(blocked_by(TKA_LIMIT_KEYS) && refiltered() == 0);
}

/* Each sync control's head head starts fails on one of our bounds and leaves us at genesis;
 * then a sync that fits brings us to the AUM after genesis, first. */
static void sync_limits(const char *head, const char *genesis_head, struct tka_hash *first_out)
{
    struct tka_hash first, second;
    char text[TKA_HASH_TEXT];
    tka_fixture_load(&aum, &genesis, &first);
    tka_fixture_add_key(&first_aum, &first, TKA_MAX_KEYS - 1);
    tka_fixture_load(&aum, &first_aum, &first);
    tka_fixture_add_key(&second_aum, &first, TKA_MAX_KEYS);
    tka_fixture_load(&aum, &second_aum, &second);
    tka_hash_text(text, &second);

    /* MissingAUMs that would trust a 65th key. */
    static struct tka_fixture_aum missing[2];
    missing[0] = first_aum;
    missing[1] = second_aum;
    CHECK(publish_peers(head, 2) == 0);
    answer_offer(text, genesis_head, missing, 2);
    CHECK(blocked_by(TKA_LIMIT_KEYS) && refiltered() == 0);
    /* Status shows the stale authority, never signed, and says why. */
    const char *s = status();
    CHECK(strstr(s, "\"Enabled\":true,\"Head\":[") && strstr(s, "\"NodeKeySigned\":false"));
    CHECK(strstr(s, "\"TrustedKeys\":[{") && strstr(s, FAIL_CLOSED_KEYS));

    /* A reply too big for our buffer, and an offer of 33 ancestors. */
    CHECK(publish_peers(head, 2) == 0);
    answer_n("/machine/tka/sync/offer", json, reply_cap);
    CHECK(blocked_by("sync reply size (24 KiB)") && refiltered() == 0);
    size_t n = fmt(json, sizeof json, "{\"Head\":\"%s\",\"Ancestors\":[", text);
    for (unsigned i = 0; i <= TKA_MAX_OFFER; i++)
        n += fmt(json + n, sizeof json - n, "%s\"%s\"", i ? "," : "", genesis_head);
    n += fmt(json + n, sizeof json - n, "]}");
    CHECK(publish_peers(head, 2) == 0);
    answer_n("/machine/tka/sync/offer", json, n);
    CHECK(blocked_by(TKA_LIMIT_OFFER) && refiltered() == 0);

    /* Control's chain fits again: the sync succeeds and peers are judged by signature. */
    tka_hash_text(text, &first);
    CHECK(publish_peers(text, 2) == 0);
    answer_offer(text, genesis_head, &first_aum, 1);
    answer_head("/machine/tka/sync/send", text);
    CHECK(!ipn_tka_fail_closed() && status_head_is(&first));
    CHECK(refiltered() == 0 && !health_has(blocked) && health_has("locked out"));
    CHECK(strstr(status(), "\"Enabled\":true,\"Head\":[") && !strstr(status(), "FailClosed"));
    *first_out = first;
}

/* c2n's log with room for all but the last byte keeps only the newest message, valid. */
static void log_fits(const char *genesis_head)
{
    static char full[32768], cut[32768]; /* genesis trusts 63 keys */
    char head[TKA_HASH_TEXT], want[TKA_HASH_TEXT + 16];
    struct json_w w;
    json_w_init(&w, full, sizeof full);
    ipn_tka_log_v1(&w, 50);
    CHECK(!w.overflow);
    size_t all = w.len;
    json_w_init(&w, cut, all - 1);
    ipn_tka_log_v1(&w, 50);
    CHECK(!w.overflow && w.len < all && json_valid(cut, w.len));
    cut[w.len] = 0; /* the message that did not fit was written past it and dropped */
    hash_of(&first_aum, head);
    fmt(want, sizeof want, "\"Hash\":\"%s\"", head);
    CHECK(strstr(full, want) && strstr(cut, want));
    fmt(want, sizeof want, "\"Hash\":\"%s\"", genesis_head);
    CHECK(strstr(full, want) && !strstr(cut, want));
}

/* A peer whose node key is {key} as a Node object, signed by fixture key signer. */
static void signed_peer(struct json_w *w, unsigned id, uint8_t key, unsigned signer)
{
    struct tka_signer s;
    uint8_t node[32] = {key}, sig[TKA_NKS_DIRECT_MAX];
    char text[73];
    memcpy(s.seed, tka_fixture_seed[signer], sizeof s.seed);
    memcpy(s.pub.b, tka_fixture_pub[signer], sizeof s.pub.b);
    const struct tka_nks_fields f = {.kind = TKA_SIG_DIRECT, .node_key = node};
    size_t n = tka_nks_sign(sig, sizeof sig, &f, &s);
    CHECK(n);
    fmt_key(text, "nodekey:", node);
    json_obj(w);
    json_key(w, "ID");
    json_u64(w, id);
    json_key_str(w, "Key", text);
    json_key(w, "KeySignature");
    json_base64(w, sig, n, JSON_BASE64_STD);
    json_obj_end(w);
}

/* Publishes a netmap at head with peers 2 to last_id: peer 3 has node key third_key, peer 5
 * is signed by fixture key 1, every other peer i has node key i and fixture key 0's
 * signature. */
static void publish_signed(const char *head, uint8_t third_key, unsigned last_id)
{
    static const char self[] =
        "{\"ID\":1,\"CapMap\":{\"https://tailscale.com/cap/tailnet-lock\":[]}}";
    struct json_w w;
    json_w_init(&w, json, sizeof json);
    json_obj(&w);
    json_key(&w, "Node");
    json_raw(&w, self, sizeof self - 1);
    json_key(&w, "Peers");
    json_arr(&w);
    for (unsigned id = 2; id <= last_id; id++)
        signed_peer(&w, id, id == 3 ? third_key : (uint8_t)id, id == 5);
    json_arr_end(&w);
    json_key(&w, "TKAInfo");
    json_obj(&w);
    json_key_str(&w, "Head", head);
    json_obj_end(&w);
    json_obj_end(&w);
    CHECK(!w.overflow);
    publish_map(json, w.len);
}

/* The IDs of the published peers, as a bit set. */
static unsigned visible(void)
{
    unsigned ids = 0;
    for (const struct nm_node *p = netmap_first(&fake_map, netmap_state(&fake_map)->peers); p;
         p = netmap_next(&fake_map, p)) {
        CHECK(p->id >= 2 && p->id <= 6);
        ids |= 1u << p->id;
    }
    return ids;
}
#define PEERS(a, b, c) ((1u << (a)) | (1u << (b)) | (1u << (c)))

/* While a sync from our head, *head, to control's new head runs, only peers kept before stay,
 * with the same node key: control's update may remove the key that signed a new one. Each
 * sync attempt that ends, up to date, failed or behind a newer netmap, refilters. Leaves
 * *head at control's new head. */
static void sync_before_filter(struct tka_hash *head)
{
    char before[TKA_HASH_TEXT], removed[TKA_HASH_TEXT], newer[TKA_HASH_TEXT];
    tka_fixture_remove_key(&second_aum, head, 1);
    tka_hash_text(before, head);
    hash_of(&second_aum, removed);
    tka_hash_text(newer, &(struct tka_hash){{1}});

    publish_signed(before, 3, 3);
    CHECK(visible() == PEERS(2, 3, 3));
    /* Peer 3's node key changed, 4 and 5 are new: all wait for the sync. */
    publish_signed(removed, 9, 5);
    CHECK(visible() == 1u << 2);
    answer_offer(removed, before, &second_aum, 1);
    CHECK(visible() == 1u << 2);
    answer_head("/machine/tka/sync/send", removed);
    CHECK(visible() == PEERS(2, 3, 4)); /* 5's signer was removed: never visible */
    tka_fixture_load(&aum, &second_aum, head);
    CHECK(status_head_is(head));

    /* A sync that finds control up to date ends while a newer netmap waits: peer 6 stays
     * hidden until that netmap's own sync ends, here by failing. */
    publish_signed(before, 9, 5);
    publish_signed(newer, 9, 6);
    CHECK(visible() == PEERS(2, 3, 4));
    answer_head("/machine/tka/sync/offer", removed);
    CHECK(visible() == PEERS(2, 3, 4) && pending);
    control_rpc_cb *cb = pending;
    pending = NULL;
    cb(NULL, 0, NULL, 0);
    CHECK(visible() == (PEERS(2, 3, 4) | 1u << 6));
}

/* A rotated peer: n node keys {first}, {first + 1}, ..., the first signed directly by fixture
 * key 0 naming wrapping key {wrap}'s public key, each later one rotated from it by that key.
 * The peer's node key is the last. */
struct rotated_peer {
    uint8_t first, n, wrap;
};
static size_t rotated_sig(uint8_t sig[TKA_NKS_MAX], const struct rotated_peer *r)
{
    struct tka_signer direct, wrapping;
    uint8_t node[32] = {r->first}, inner[TKA_NKS_MAX];
    memcpy(direct.seed, tka_fixture_seed[0], 32);
    memcpy(direct.pub.b, tka_fixture_pub[0], 32);
    memset(wrapping.seed, r->wrap, 32);
    crypto_ed25519_pubkey(wrapping.pub.b, wrapping.seed);
    struct tka_nks_fields f = {
        .kind = TKA_SIG_DIRECT, .node_key = node, .wrap = wrapping.pub.b, .wrap_len = 32};
    size_t len = tka_nks_sign(sig, TKA_NKS_MAX, &f, &direct);
    for (unsigned i = 1; i < r->n; i++) {
        memcpy(inner, sig, len);
        node[0] = (uint8_t)(r->first + i);
        f = (struct tka_nks_fields){
            .kind = TKA_SIG_ROTATION, .node_key = node, .nested = inner, .nested_len = len};
        len = tka_nks_sign(sig, TKA_NKS_MAX, &f, &wrapping);
    }
    CHECK(len);
    return len;
}

/* Publishes peers 2 on, rotated as r says, at head; returns the visible ones. */
static unsigned publish_rotated(const char *head, const struct rotated_peer *r, unsigned n)
{
    static const char self[] =
        "{\"ID\":1,\"CapMap\":{\"https://tailscale.com/cap/tailnet-lock\":[]}}";
    uint8_t sig[TKA_NKS_MAX], node[32] = {0};
    char text[KEY_NODE_TEXT_MAX];
    struct json_w w;
    json_w_init(&w, json, sizeof json);
    json_obj(&w);
    json_key(&w, "Node");
    json_raw(&w, self, sizeof self - 1);
    json_key(&w, "Peers");
    json_arr(&w);
    for (unsigned i = 0; i < n; i++) {
        size_t len = rotated_sig(sig, &r[i]);
        node[0] = (uint8_t)(r[i].first + r[i].n - 1);
        fmt_key(text, "nodekey:", node);
        json_obj(&w);
        json_key(&w, "ID");
        json_u64(&w, i + 2);
        json_key_str(&w, "Key", text);
        json_key(&w, "KeySignature");
        json_base64(&w, sig, len, JSON_BASE64_STD);
        json_obj_end(&w);
    }
    json_arr_end(&w);
    json_key(&w, "TKAInfo");
    json_obj(&w);
    json_key_str(&w, "Head", head);
    json_obj_end(&w);
    json_obj_end(&w);
    CHECK(!w.overflow);
    publish_map(json, w.len);
    return visible();
}

/* rotationTracker.obsoleteKeys: of the rotations whose chains began with a direct signature
 * naming the same wrapping key, the one with the most previous keys stays; when the most is
 * shared, every one of them goes. Direct signatures and other wrapping keys are not judged. */
static void rotation_ties(const struct tka_hash *at)
{
    char head[TKA_HASH_TEXT];
    tka_hash_text(head, at);
    const struct rotated_peer longest[] = {
        {0x20, 2, 0xa}, {0x30, 3, 0xa}, {0x40, 2, 0xb}, {0x50, 1, 0xa}};
    CHECK(publish_rotated(head, longest, 4) == PEERS(3, 4, 5));
    const struct rotated_peer tie[] = {{0x20, 2, 0xa}, {0x30, 2, 0xa}, {0x40, 2, 0xb}};
    CHECK(publish_rotated(head, tie, 3) == 1u << 4);
    const struct rotated_peer tie_above_shorter[] = {
        {0x20, 3, 0xa}, {0x30, 3, 0xa}, {0x40, 2, 0xa}, {0x50, 2, 0xb}};
    CHECK(publish_rotated(head, tie_above_shorter, 4) == 1u << 5);
    CHECK(!pending);
}

int main(void)
{
    char head[TKA_HASH_TEXT], genesis_head[TKA_HASH_TEXT], dir[256], path[256];
    uint8_t nl[64];
    tka_fixture_keys();
    memcpy(nl, tka_fixture_seed[0], 32);
    memcpy(nl + 32, tka_fixture_pub[0], 32);
    scratch_unused_file(dir, path, sizeof path, "unit_ipn_tka.state");
    ipn_profile_fixture_write(path, NULL, nl);
    ipn_tka_start();
    CHECK(installed);
    memset(head, 'A', TKA_HASH_TEXT - 1);
    head[TKA_HASH_TEXT - 1] = 0;
    bootstrap_limits(head);

    /* 63 keys bootstraps, then sends our head to control. */
    tka_fixture_genesis(&genesis, TKA_MAX_KEYS - 1);
    hash_of(&genesis, genesis_head);
    CHECK(publish_peers(head, 2) == 0);
    /* A write waits while the sync holds the RPC helper. */
    CHECK(pending && ipn_tka_rpc_claim(IPN_TKA_WRITE_LEASE, NULL) == IPN_TKA_QUEUED);
    ipn_tka_rpc_release(IPN_TKA_WRITE_LEASE);
    bootstrap();
    CHECK(ipn_tka_active());
    /* The offer fails as it would for the reference, but the authority now fits. */
    answer("/machine/tka/sync/offer", "{\"Head\":\"\"}");
    CHECK(!health_has(blocked));
    struct tka_hash ours;
    sync_limits(head, genesis_head, &ours);
    log_fits(genesis_head);
    sync_before_filter(&ours);
    rotation_ties(&ours);
    /* Free again once the sync ended. */
    CHECK(!pending && ipn_tka_rpc_claim(IPN_TKA_WRITE_LEASE, NULL) == IPN_TKA_HELD);
    ipn_tka_rpc_release(IPN_TKA_WRITE_LEASE);
    scratch_remove(dir);
    return 0;
}
