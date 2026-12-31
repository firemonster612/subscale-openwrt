/* Track failed tlsdial certificate verification by SNI, as health.Tracker does.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "health/health_tls.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "health/health.h"
#include "health/health_ids.h"
#include "health/health_tls_internal.h"
#include <openssl/x509.h>
#include <stddef.h>
#include <string.h>

enum {
    TLS_ERROR_HOSTS = 8,
    TLS_SERVER_NAME = 256
};
static const char error_prefix[] = "likely intercepted connection; certificate is self-signed by ";

struct tls_connection_error {
    char host[TLS_SERVER_NAME];
    char issuer[HEALTH_TLS_ERROR_MAX - sizeof error_prefix + 2];
};
static struct tls_connection_error errors[TLS_ERROR_HOSTS];
static unsigned replace_next;

static int self_issued(const X509 *leaf)
{
    const unsigned char *subject, *issuer;
    size_t subject_len, issuer_len;
    return X509_NAME_get0_der(X509_get_subject_name(leaf), &subject, &subject_len) &&
        X509_NAME_get0_der(X509_get_issuer_name(leaf), &issuer, &issuer_len) &&
        subject_len == issuer_len && !memcmp(subject, issuer, subject_len);
}

static struct tls_connection_error *error_slot(const char *host, int save)
{
    struct tls_connection_error *free_slot = NULL;
    for (unsigned i = 0; i < TLS_ERROR_HOSTS; i++) {
        struct tls_connection_error *e = &errors[i];
        if (*e->issuer && !strcmp(e->host, host))
            return e;
        if (!*e->issuer && !free_slot)
            free_slot = e;
    }
    if (!save || free_slot)
        return save ? free_slot : NULL;
    return &errors[replace_next++ % TLS_ERROR_HOSTS];
}

void health_tls_certificate(const char *host, const X509 *leaf, int verified)
{
    if (!host)
        host = "";
    int failed = leaf && !verified;
    int intercepted = failed && self_issued(leaf);
    char issuer[sizeof errors[0].issuer] = "";
    if (intercepted || (UTS_HAS_DEBUG && failed))
        health_tls_issuer(issuer, sizeof issuer, X509_get_issuer_name(leaf));
    health_tls_blockblame(failed ? leaf : NULL, issuer);
    struct tls_connection_error *e = error_slot(host, intercepted && *issuer);
    if (e) {
        fmt_copy(e->host, sizeof e->host, host);
        fmt_copy(e->issuer, sizeof e->issuer, intercepted ? issuer : "");
    }
}

void health_tls_refresh(void)
{
    for (unsigned i = 0; i < TLS_ERROR_HOSTS; i++) {
        const struct tls_connection_error *e = &errors[i];
        if (*e->issuer) {
            char msg[HEALTH_TLS_ERROR_MAX + 1];
            fmt(msg, sizeof msg, "%s%s", error_prefix, e->issuer);
            health_set_args(HEALTH_TLS_CONNECTION, (const char *const[]){e->host, msg});
            return;
        }
    }
    health_clear(HEALTH_TLS_CONNECTION);
}
