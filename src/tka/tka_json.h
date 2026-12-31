/* Tailnet lock values as text: JSON as encoding/json writes and reads the reference's values,
 * the kinds' String methods, and deeplink validation (tka_json.c, tka_json_in.c,
 * tka_deeplink.c). */
#ifndef SUBSCALE_TKA_JSON_H
#define SUBSCALE_TKA_JSON_H
#include "tka/tka.h"
#include <stddef.h>
#include <stdint.h>

struct json_w;

/* AUMKind.String: a kind's name, or "AUM?<n>" in out. */
const char *tka_aum_kind_name(unsigned kind, char out[16]);
/* KeyKind.String: "invalid", "25519" or "Key?<n>". */
const char *tka_key_kind_name(unsigned kind, char out[16]);
/* tka.NodeKeySignature of a MarshaledSignature; the zero signature when it does not
 * decode, as ipnlocal leaves it. */
void tka_nks_json(struct json_w *w, const uint8_t *sig, size_t n);
/* ipnstate.TKAKey for each key s trusts, as an array. */
void tka_trusted_keys_json(struct json_w *w, const struct tka_state *s);
/* tka.AUM, the log's stanza for kinds it has no text for. */
void tka_aum_json(struct json_w *w, const struct tka_aum *a);
/* tslockjsonv1.LogMessage: the hash, the AUM's fields that are set, and its raw bytes. */
void tka_aum_json_v1(struct json_w *w, const struct tka_aum *a);
/* tka.Key as Go writes it, {Kind, Votes, Public, Meta}, with k's metadata at meta +
 * k->meta_off (meta may be NULL without any). */
void tka_key_json(struct json_w *w, const struct tka_key *k, const uint8_t *meta);
/* A JSON tka.Key, as encoding/json decodes it, into its canonical CBOR map in out[0..cap);
 * its length, or 0 when it is not one or does not fit. */
size_t tka_key_from_json(const char *v, size_t n, uint8_t *out, size_t cap);
/* A JSON []byte of at most 64 bytes (base64, or null for nil) as one CBOR byte string (or
 * null) in out[0..cap); its length, or 0 when it is not one or does not fit. */
size_t tka_bytes_from_json(const char *v, size_t n, uint8_t *out, size_t cap);

/* Authority.ValidateDeeplink of url[0..n) with the authority's StateID1, as the JSON of
 * tka.DeeplinkValidationResult; refused writes the result of a check that failed before
 * (no authority). A URL over TKA_DEEPLINK_MAX bytes is refused with our limit's text. */
#define TKA_DEEPLINK_MAX 1024
void tka_deeplink_json(struct json_w *w, const char *url, size_t n, uint64_t state_id);
void tka_deeplink_refused_json(struct json_w *w, const char *error);
#endif
