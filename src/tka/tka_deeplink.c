/* Authority.ValidateDeeplink: a tailscale://sign-device/v1/ deeplink's query fields and
 * their HMAC-SHA256 keyed by the authority's StateID1, answered as the JSON of
 * tka.DeeplinkValidationResult. The URL is split as Go's url.Parse does (tka_deeplink_url.c);
 * a tailscale://sign-device URL it rejects answers TKA_DEEPLINK_MALFORMED.
 * Ported from Tailscale v1.104.7 tka/deeplink.go, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/ascii.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/lit.h"
#include "crypto/crypto.h"
#include "proto/json_write.h"
#include "tka/tka.h"
#include "tka/tka_internal.h"
#include "tka/tka_json.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* The query values, or before them the text of an error that names a part of the URL. */
static char scratch[3 * TKA_DEEPLINK_MAX + 128];

/* The query's fields, in DeeplinkValidationResult's order, then the HMAC. */
enum {
    NK,
    TP,
    DN,
    OS,
    EM,
    HM,
    FIELDS
};
static const char *const names[FIELDS] = {"nk", "tp", "dn", "os", "em", "hm"};

static void result(struct json_w *w, const char *error, const char *const *v, const size_t *len)
{
    static const char *const keys[] = {"NodeKey", "TLPub", "DeviceName", "OSName", "EmailAddress"};
    json_obj(w);
    json_key_bool(w, "IsValid", !error);
    json_key_str(w, "Error", error ? error : "");
    json_key_u64(w, "Version", 0);
    for (unsigned i = 0; i < 5; i++) {
        json_key(w, keys[i]);
        json_str(w, v ? v[i] : "", v ? len[i] : 0);
    }
    json_obj_end(w);
}

void tka_deeplink_refused_json(struct json_w *w, const char *error)
{
    result(w, error, NULL, NULL);
}

/* The URL's scheme, host and path checked; NULL or the error. */
static const char *check_url(const struct tka_link *u)
{
    if (!u->host) {
        size_t n = fmt(scratch, sizeof scratch, "unhandled scheme ");
        for (size_t i = 0; i < u->scheme_len; i++) { /* url.Parse lower-cases it */
            char c = u->scheme[i];
            scratch[n++] = (char)(ascii_is_upper(c) ? c + 32 : c);
        }
        fmt(scratch + n, sizeof scratch - n, ", expected tailscale");
        return scratch;
    }
    if (!tka_link_signs_device(u)) {
        fmt(scratch, sizeof scratch, "unhandled host %.*s, expected sign-device", (int)u->host_len,
            u->host);
        return scratch;
    }
    if (!u->valid)
        return TKA_DEEPLINK_MALFORMED;
    if (u->parts != 3)
        return "invalid path components number found";
    if (u->version_len != 2 || memcmp(u->version, LIT("v1")) != 0) {
        fmt(scratch, sizeof scratch, "expected v1 deeplink version, found something else: %.*s",
            (int)u->version_len, u->version);
        return scratch;
    }
    return NULL;
}

/* The query's fields into v, in scratch, and the HMAC checked; NULL or the error. The
 * values take at most the query's length and a NUL each, then the HMAC's input as much. */
static const char *check_fields(const struct tka_link *u, const char *v[FIELDS], size_t len[FIELDS],
                                uint64_t state_id)
{
    static const char *const missing[FIELDS] = {
        "missing nk (NodeKey) query parameter",      "missing tp (TLPub) query parameter",
        "missing dn (DeviceName) query parameter",   NULL,
        "missing em (EmailAddress) query parameter", "missing hm (HMAC) query parameter"};
    size_t used = 0, n = 0;
    for (unsigned i = 0; i < FIELDS; i++) {
        v[i] = scratch + used;
        len[i] = tka_link_query_get(u->query, u->query_len, names[i], scratch + used);
        used += len[i] + 1;
        /* The reference checks the device name a second time where it means the OS name,
         * so an empty OS name passes. */
        if (!len[i] && missing[i])
            return missing[i];
    }
    uint8_t key[8], mac[32], got[32];
    for (unsigned i = 0; i < HM; i++) {
        memcpy(scratch + used + n, v[i], len[i]);
        n += len[i];
    }
    for (unsigned i = 0; i < 8; i++)
        key[i] = (uint8_t)(state_id >> (8 * i));
    crypto_hmac_sha256(mac, key, sizeof key, scratch + used, n);
    n = len[HM];
    for (size_t i = 0; i < n; i++)
        if (hex_digit((unsigned char)v[HM][i]) < 0)
            return "could not hex-decode hmac";
    if (n % 2)
        return "could not hex-decode hmac";
    if (n != 64 || hex_decode(got, v[HM], n) || !crypto_equal(got, mac, 32))
        return "hmac authentication failed";
    return NULL;
}

void tka_deeplink_json(struct json_w *w, const char *url, size_t n, uint64_t state_id)
{
    struct tka_link u;
    const char *v[FIELDS], *error;
    size_t len[FIELDS];
    if (n > TKA_DEEPLINK_MAX) {
        result(w, TKA_LIMIT_TEXT("deeplink size (" FMT_TEXT(TKA_DEEPLINK_MAX) " bytes)"), NULL,
               NULL);
        return;
    }
    tka_link_parse(url, n, &u);
    error = check_url(&u);
    if (!error)
        error = check_fields(&u, v, len, state_id);
    result(w, error, error ? NULL : v, len);
}
