/* A certificate and its private key, as stored and served, and whether a cached pair is
 * still good. */
#ifndef SUBSCALE_ACME_PAIR_H
#define SUBSCALE_ACME_PAIR_H
#include "acme/acme_crypto.h"
#include "acme/acme_order.h"
#include <stddef.h>
#include <stdint.h>
enum {
    ACME_KEY_MAX = 8 * 1024 /* PEM for RSA keys through 8192 bits */
};
struct acme_pair {
    char key[ACME_KEY_MAX], cert[ACME_BODY_MAX];
    size_t key_len, cert_len;
    int64_t not_before, not_after; /* the leaf's, once acme_pair_load_validity has read them */
};
/* Read the leaf's validity dates into pair, then return whether the pair is usable for
 * domain at now: key match, SAN, time, server usage and chain. Debug directory permits
 * unknown trust anchors only, as the reference's non-production cache does. */
int acme_pair_load_validity(const char *domain, struct acme_pair *pair, int64_t now);
/* Whether less than validity_ns remains (min_validity); acme_renew owns the default rule. */
int acme_pair_renew(const struct acme_pair *pair, int64_t now, int64_t validity_ns);
#endif
