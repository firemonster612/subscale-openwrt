/* Cache one renewal time per domain, as shouldStartDomainRenewal's renewCertAt does. */
/* Ported from Tailscale v1.104.7; Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "acme/acme_renew.h"
#include "acme/acme_crypto.h"
#include "acme/acme_order.h"
#include "acme/acme_pair.h"
#include "base/random.h"
#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <stdint.h>
#include <string.h>

enum {
    ACME_RENEW_SLOTS = 8
};
struct acme_renewal {
    uint64_t domain;
    int64_t at;
};
static struct acme_renewal acme_renewals[ACME_RENEW_SLOTS];
static unsigned acme_renew_next;

static int encode(char *out, size_t cap, const unsigned char *data, int len)
{
    return len >= 0 && (!len || acme_base64(out, cap, data, (size_t)len)) ? 0 : -1;
}
int acme_previous(const struct acme_pair *pair, struct acme_previous *out)
{
    memset(out, 0, sizeof *out);
    BIO *b = BIO_new_mem_buf(pair->cert, (int)pair->cert_len);
    X509 *leaf = b ? PEM_read_bio_X509(b, NULL, NULL, NULL) : NULL;
    BIGNUM *serial = leaf ? ASN1_INTEGER_to_BN(X509_get0_serialNumber(leaf), NULL) : NULL;
    const ASN1_OCTET_STRING *aki = leaf ? X509_get0_authority_key_id(leaf) : NULL;
    unsigned char bytes[64];
    char half[ACME_CERT_ID_MAX / 2];
    int ok = serial && BN_num_bytes(serial) <= (int)sizeof bytes &&
        !encode(out->id, sizeof half, aki ? ASN1_STRING_get0_data(aki) : NULL,
                aki ? ASN1_STRING_length(aki) : 0) &&
        !encode(half, sizeof half, bytes, BN_bn2bin(serial, bytes));
    if (ok) {
        size_t n = strlen(out->id);
        out->id[n] = '.';
        memcpy(out->id + n + 1, half, strlen(half) + 1);
        out->not_before = pair->not_before;
        out->not_after = pair->not_after;
    } else
        out->id[0] = 0;
    BN_free(serial);
    X509_free(leaf);
    BIO_free(b);
    return ok ? 0 : -1;
}
static uint64_t key(const char *domain)
{
    uint8_t digest[32];
    uint64_t k = 0;
    if (EVP_Digest(domain, strlen(domain), digest, NULL, EVP_sha256(), NULL))
        memcpy(&k, digest, sizeof k);
    return k | 1;
}
static struct acme_renewal *find(const char *domain)
{
    uint64_t k = key(domain);
    for (unsigned i = 0; i < ACME_RENEW_SLOTS; i++)
        if (acme_renewals[i].domain == k)
            return &acme_renewals[i];
    return NULL;
}
enum acme_due acme_renew_due(const char *domain, int64_t now)
{
    const struct acme_renewal *r = find(domain);
    if (!r)
        return ACME_DUE_UNKNOWN;
    return now > r->at ? ACME_DUE_NOW : ACME_DUE_NOT_YET;
}
int64_t acme_renew_decide(const char *domain, const struct acme_previous *previous,
                          const int64_t *window)
{
    int64_t at = previous->not_before + (previous->not_after - previous->not_before) * 2 / 3;
    if (window) {
        uint64_t r;
        random_bytes(&r, sizeof r);
        at = window[0];
        if (window[1] > window[0])
            at += (int64_t)(r % (uint64_t)(window[1] - window[0]));
    }
    struct acme_renewal *slot = find(domain);
    if (!slot)
        slot = &acme_renewals[acme_renew_next++ % ACME_RENEW_SLOTS];
    *slot = (struct acme_renewal){key(domain), at};
    return at;
}
void acme_renew_forget(const char *domain)
{
    struct acme_renewal *r = find(domain);
    if (r)
        *r = (struct acme_renewal){0};
}
