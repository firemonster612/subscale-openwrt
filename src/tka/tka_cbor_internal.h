/* Private to src/tka/: the CBOR subset tailnet lock uses. Decoding follows tka's strict
 * fxamacker/cbor options (no indefinite lengths, no tags, unique map keys, 16 nesting levels,
 * 4096 array elements, 1024 map pairs, valid UTF-8). Decoding into a schema and encoding it
 * again, as Go's Unserialize then Serialize, gives CTAP2 canonical bytes: unknown keys
 * dropped, omitempty applied, minimal integers and sorted map keys. */
#ifndef SUBSCALE_TKA_CBOR_INTERNAL_H
#define SUBSCALE_TKA_CBOR_INTERNAL_H
#include <stddef.h>
#include <stdint.h>

enum {
    CBOR_UINT = 0,
    CBOR_NEGINT = 1,
    CBOR_BYTES = 2,
    CBOR_TEXT = 3,
    CBOR_ARRAY = 4,
    CBOR_MAP = 5,
    CBOR_TAG = 6,
    CBOR_SIMPLE = 7,
    CBOR_NULL = 0xf6,
    CBOR_MAX_DEPTH = 16
};
enum tka_aum_cbor_key {
    TKA_AUM_CBOR_MESSAGE_KIND = 1,
    TKA_AUM_CBOR_PREV_AUM_HASH = 2,
    TKA_AUM_CBOR_KEY = 3,
    TKA_AUM_CBOR_KEY_ID = 4,
    TKA_AUM_CBOR_STATE = 5,
    TKA_AUM_CBOR_VOTES = 6,
    TKA_AUM_CBOR_META = 7,
    TKA_AUM_CBOR_SIGNATURES = 23,
};
enum tka_sig_cbor_key {
    TKA_SIG_CBOR_KEY_ID = 1,
    TKA_SIG_CBOR_SIGNATURE = 2,
};
enum tka_key_cbor_key {
    TKA_KEY_CBOR_KIND = 1,
    TKA_KEY_CBOR_VOTES = 2,
    TKA_KEY_CBOR_PUBLIC = 3,
    TKA_KEY_CBOR_META = 12,
};
enum tka_state_cbor_key {
    TKA_STATE_CBOR_LAST_AUM_HASH = 1,
    TKA_STATE_CBOR_DISABLEMENT_VALUES = 2,
    TKA_STATE_CBOR_KEYS = 3,
    TKA_STATE_CBOR_ID1 = 4,
    TKA_STATE_CBOR_ID2 = 5,
};
enum tka_nks_cbor_key {
    TKA_NKS_CBOR_SIG_KIND = 1,
    TKA_NKS_CBOR_PUBKEY = 2,
    TKA_NKS_CBOR_KEY_ID = 3,
    TKA_NKS_CBOR_SIGNATURE = 4,
    TKA_NKS_CBOR_NESTED = 5,
    TKA_NKS_CBOR_WRAPPING_PUBKEY = 6,
};
enum tka_aum_present {
    TKA_AUM_HAS_KIND = 1u << TKA_AUM_CBOR_MESSAGE_KIND,
    TKA_AUM_HAS_PREV = 1u << TKA_AUM_CBOR_PREV_AUM_HASH,
    TKA_AUM_HAS_KEY = 1u << TKA_AUM_CBOR_KEY,
    TKA_AUM_HAS_KEY_ID = 1u << TKA_AUM_CBOR_KEY_ID,
    TKA_AUM_HAS_STATE = 1u << TKA_AUM_CBOR_STATE,
    TKA_AUM_HAS_VOTES = 1u << TKA_AUM_CBOR_VOTES,
    TKA_AUM_HAS_META = 1u << TKA_AUM_CBOR_META,
    TKA_AUM_HAS_SIGNATURES = 1u << TKA_AUM_CBOR_SIGNATURES,
};
struct cbor_r {
    const uint8_t *p;
    size_t n, pos;
};
/* One item head: its major type and argument (a length, count or integer). A null or
 * undefined is major CBOR_SIMPLE with arg 22 or 23. -1 for truncation, indefinite lengths,
 * tags and reserved encodings. */
int tka_cbor_head(struct cbor_r *r, uint8_t *major, uint64_t *arg);
/* Skips one well-formed item at depth (1 for a top-level item); -1 if it is not. */
int tka_cbor_skip(struct cbor_r *r, unsigned depth);
/* Whether the next item is null or undefined, consuming it when it is. */
int tka_cbor_null(struct cbor_r *r);

struct cbor_w {
    uint8_t *p;
    size_t cap, len;
    int overflow;
};
void tka_cbor_put_head(struct cbor_w *w, uint8_t major, uint64_t arg);
void tka_cbor_put_raw(struct cbor_w *w, const void *p, size_t n);
void tka_cbor_put_bytes(struct cbor_w *w, const void *p, size_t n);

/* A Go struct field as tka declares it with `cbor:"key,keyasint[,omitempty]"`. POINTER
 * fields decode null as nil and encode nil as null (or omit it). STRUCT elements of an
 * ARRAY use elem's schema in sub. */
enum cbor_kind {
    CBOR_KIND_U8,
    CBOR_KIND_U64,
    CBOR_KIND_I64,
    CBOR_KIND_BYTES,
    CBOR_KIND_HASH, /* [32]byte */
    CBOR_KIND_STRUCT,
    CBOR_KIND_BYTES_ARRAY,
    CBOR_KIND_STRUCT_ARRAY,
    CBOR_KIND_STRMAP /* map[string]string */
};
enum {
    CBOR_OMITEMPTY = 1,
    CBOR_POINTER = 2
};
struct cbor_schema;
struct cbor_field {
    uint8_t key, kind, flags;
    const struct cbor_schema *sub;
};
struct cbor_schema {
    const struct cbor_field *fields; /* ascending keys */
    uint8_t count;
};
/* Decodes in[0..n) as one value of schema s and appends its canonical encoding to w.
 * present, if not NULL, gets bit k for each top-level key k < 32 holding a non-null value
 * (a non-nil field in Go). Returns 0, or -1 for input Go rejects (and some it accepts that
 * well-formed peers never send: non-integer struct keys matching a field name, byte arrays
 * that are not 32 bytes, maps of more than 64 strings). w->overflow reports a full w. */
int tka_cbor_canonical(const uint8_t *in, size_t n, const struct cbor_schema *s, struct cbor_w *w,
                       uint32_t *present);
#endif
