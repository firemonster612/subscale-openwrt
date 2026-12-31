/* Key metadata and key counts at and past the state's bounds fail with their bound's code
 * before any copy, and the metadata arena compacts without losing what the keys hold. */
#include "../support/check.h"
#include "tka/tka.h"
#include "tka/tka_cbor_internal.h"
#include "tka/tka_sign.h"
#include "tka/tka_testing.h"
#include <string.h>

static struct tka_aum aum;
static struct tka_state state;
static uint8_t text[4096];

/* Key i with metadata {"m": value} of meta_bytes key and value bytes in all (0: none). */
static void put_key(struct cbor_w *w, unsigned i, size_t meta_bytes, uint8_t fill)
{
    uint8_t pub[32] = {(uint8_t)i, (uint8_t)(i >> 8), 1};
    tka_cbor_put_head(w, CBOR_MAP, meta_bytes ? 4 : 3);
    tka_cbor_put_head(w, CBOR_UINT, TKA_KEY_CBOR_KIND);
    tka_cbor_put_head(w, CBOR_UINT, TKA_KEY_25519);
    tka_cbor_put_head(w, CBOR_UINT, TKA_KEY_CBOR_VOTES);
    tka_cbor_put_head(w, CBOR_UINT, 1);
    tka_cbor_put_head(w, CBOR_UINT, TKA_KEY_CBOR_PUBLIC);
    tka_cbor_put_bytes(w, pub, 32);
    if (!meta_bytes)
        return;
    memset(text, fill, meta_bytes);
    tka_cbor_put_head(w, CBOR_UINT, TKA_KEY_CBOR_META);
    tka_cbor_put_head(w, CBOR_MAP, 1);
    tka_cbor_put_head(w, CBOR_TEXT, 1);
    tka_cbor_put_raw(w, "m", 1);
    tka_cbor_put_head(w, CBOR_TEXT, meta_bytes - 1);
    tka_cbor_put_raw(w, text, meta_bytes - 1);
}

/* A checkpoint trusting nkeys keys with meta_bytes of metadata each; its tka_aum_state. */
static int checkpoint(unsigned nkeys, size_t meta_bytes)
{
    static uint8_t buf[TKA_AUM_MAX];
    uint8_t disablement[32] = {7};
    struct cbor_w w = {buf, sizeof buf, 0, 0};
    tka_cbor_put_head(&w, CBOR_MAP, 2);
    tka_cbor_put_head(&w, CBOR_UINT, TKA_AUM_CBOR_MESSAGE_KIND);
    tka_cbor_put_head(&w, CBOR_UINT, TKA_AUM_CHECKPOINT);
    tka_cbor_put_head(&w, CBOR_UINT, TKA_AUM_CBOR_STATE);
    tka_cbor_put_head(&w, CBOR_MAP, 2);
    tka_cbor_put_head(&w, CBOR_UINT, TKA_STATE_CBOR_DISABLEMENT_VALUES);
    tka_cbor_put_head(&w, CBOR_ARRAY, 1);
    tka_cbor_put_bytes(&w, disablement, 32);
    tka_cbor_put_head(&w, CBOR_UINT, TKA_STATE_CBOR_KEYS);
    tka_cbor_put_head(&w, CBOR_ARRAY, nkeys);
    for (unsigned i = 0; i < nkeys; i++)
        put_key(&w, i, meta_bytes, 'a');
    CHECK(!w.overflow && !tka_aum_load(&aum, buf, w.len));
    return tka_aum_state(&aum, &state);
}

/* Applies an UpdateKey of key i to state with new metadata. */
static int update_meta(unsigned i, size_t meta_bytes, uint8_t fill)
{
    uint8_t buf[1024], id[32] = {(uint8_t)i, 0, 1};
    struct cbor_w w = {buf, sizeof buf, 0, 0};
    tka_cbor_put_head(&w, CBOR_MAP, 4);
    tka_cbor_put_head(&w, CBOR_UINT, TKA_AUM_CBOR_MESSAGE_KIND);
    tka_cbor_put_head(&w, CBOR_UINT, TKA_AUM_UPDATE_KEY);
    tka_cbor_put_head(&w, CBOR_UINT, TKA_AUM_CBOR_PREV_AUM_HASH);
    tka_cbor_put_bytes(&w, state.last.b, sizeof state.last.b);
    tka_cbor_put_head(&w, CBOR_UINT, TKA_AUM_CBOR_KEY_ID);
    tka_cbor_put_bytes(&w, id, 32);
    memset(text, fill, meta_bytes);
    tka_cbor_put_head(&w, CBOR_UINT, TKA_AUM_CBOR_META);
    tka_cbor_put_head(&w, CBOR_MAP, 1);
    tka_cbor_put_head(&w, CBOR_TEXT, 1);
    tka_cbor_put_raw(&w, "m", 1);
    tka_cbor_put_head(&w, CBOR_TEXT, meta_bytes - 1);
    tka_cbor_put_raw(&w, text, meta_bytes - 1);
    CHECK(!w.overflow && !tka_aum_load(&aum, buf, w.len));
    return tka_state_apply(&state, tka_test_verified(&aum));
}

/* Key i's metadata value is meta_bytes - 1 bytes of fill. */
static int meta_is(unsigned i, size_t meta_bytes, uint8_t fill)
{
    const struct tka_key *k = &state.keys[i];
    const uint8_t *v = state.meta + k->meta_off + 6; /* map, "m" and a 2-byte text head */
    if (k->meta_len != meta_bytes + 5)
        return 0;
    for (size_t j = 0; j + 1 < meta_bytes; j++)
        if (v[j] != fill)
            return 0;
    return 1;
}

static void key_limit_text(void)
{
    static const char expected[] = "this client's limit on trusted keys (64) was exceeded";
    const uint8_t disablement[34] = {0x58, 32, 7};
    struct tka_genesis g = {.disable = disablement,
                            .disable_len = sizeof disablement,
                            .ndisable = 1,
                            .nkeys = TKA_MAX_KEYS + 1};
    char err[TKA_ERR_MAX];
    CHECK(tka_create(&aum, &g, NULL, err) == TKA_ELIMIT_KEYS);
    CHECK_STR(err, expected);

    static struct tka_builder builder;
    CHECK(!checkpoint(TKA_MAX_KEYS, 0));
    tka_builder_start(&builder, &state, &state.last);
    uint8_t key[64];
    struct cbor_w w = {key, sizeof key, 0, 0};
    put_key(&w, TKA_MAX_KEYS, 0, 0);
    CHECK(!w.overflow && tka_builder_add_key(&builder, key, w.len, err) == TKA_ELIMIT_KEYS);
    CHECK_STR(err, expected);
}

static int output_full(void *ctx, const struct tka_aum *a)
{
    (void)ctx;
    (void)a;
    return 1;
}

/* Each bound's code names its bound; a TKA_ELIMIT the caller's own full output caused, and
 * any other error, name none. */
static void limit_reasons(void)
{
    static struct tka_builder builder;
    static struct tka_aum scratch;
    static const struct tka_signer signer;
    char err[TKA_ERR_MAX];
    uint8_t key[64];
    CHECK_STR(tka_limit_reason(TKA_ELIMIT_KEYS), TKA_LIMIT_KEYS);
    CHECK_STR(tka_limit_reason(TKA_ELIMIT_NKS), TKA_LIMIT_NKS);
    CHECK(!tka_limit_reason(TKA_EIO) && !tka_limit_reason(0));
    CHECK(!checkpoint(2, 0));
    tka_builder_start(&builder, &state, &state.last);
    builder.signer = &signer;
    builder.aum = &scratch;
    builder.emit = output_full;
    struct cbor_w w = {key, sizeof key, 0, 0};
    put_key(&w, 5, 0, 0);
    int rc = tka_builder_add_key(&builder, key, w.len, err);
    CHECK(rc == TKA_ELIMIT && !*err && !tka_limit_reason(rc));
}

int main(void)
{
    /* 512 bytes is the most a key may hold; four such keys outgrow the 2048-byte arena. */
    CHECK(!checkpoint(3, 512) && state.nkeys == 3 && meta_is(2, 512, 'a'));
    CHECK(!tka_aum_validate(&aum));
    CHECK(checkpoint(4, 512) == TKA_ELIMIT_META);
    CHECK(tka_aum_validate(&aum) == TKA_ELIMIT_META);
    /* One key longer than the whole arena is rejected before any copy. */
    CHECK(checkpoint(1, 3000) == TKA_ELIMIT_META);
    CHECK(!checkpoint(TKA_MAX_KEYS, 0) && state.nkeys == TKA_MAX_KEYS);
    CHECK(checkpoint(TKA_MAX_KEYS + 1, 0) == TKA_ELIMIT_KEYS);
    key_limit_text();
    limit_reasons();

    /* Updates fill the arena with dead metadata; compacting keeps every key's own. */
    CHECK(!checkpoint(2, 512));
    for (unsigned round = 0; round < 6; round++) {
        uint8_t fill = (uint8_t)('b' + round);
        CHECK(!update_meta(round % 2, 512, fill));
        CHECK(meta_is(round % 2, 512, fill) && meta_is(1 - round % 2, 512, (uint8_t)(fill - 1)));
    }
    /* An update replaces a key's metadata, so a full arena takes a same-size update, as the
     * reference does. */
    CHECK(!checkpoint(3, 512) && !update_meta(1, 512, 'z'));
    CHECK(meta_is(0, 512, 'a') && meta_is(1, 512, 'z') && meta_is(2, 512, 'a'));
    return 0;
}
