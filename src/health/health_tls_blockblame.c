/* Recognize issuers and SAN email addresses from Tailscale's blockblame rules.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "health/health.h"
#include "health/health_ids.h"
#include "health/health_tls_internal.h"
#include <openssl/asn1.h>
#include <openssl/obj_mac.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <stddef.h>
#include <string.h>
#include <strings.h>

static int has_email(const GENERAL_NAMES *names, const char *needle)
{
    size_t len = strlen(needle);
    for (int i = 0; i < sk_GENERAL_NAME_num(names); i++) {
        const GENERAL_NAME *n = sk_GENERAL_NAME_value(names, i);
        if (n->type != GEN_EMAIL)
            continue;
        const char *email = (const char *)ASN1_STRING_get0_data(n->d.rfc822Name);
        int bytes = ASN1_STRING_length(n->d.rfc822Name);
        for (size_t j = 0; j + len <= (size_t)bytes; j++)
            if (!strncasecmp(email + j, needle, len))
                return 1;
    }
    return 0;
}

static const char *match(const char *issuer, const GENERAL_NAMES *names)
{
    if (strcasestr(issuer, "Aruba"))
        return "Aruba Networks";
    if (strcasestr(issuer, "Cisco"))
        return "Cisco";
    if (strcasestr(issuer, "Fortinet") || has_email(names, "support@fortinet.com"))
        return "Fortinet";
    if (has_email(names, "mobile@huawei.com"))
        return "Huawei";
    if (strcasestr(issuer, "Palo Alto Networks") || strcasestr(issuer, "PAN-FW"))
        return "Palo Alto Networks";
    if (strcasestr(issuer, "Sophos"))
        return "Sophos";
    if (strcasestr(issuer, "UniFi") || strcasestr(issuer, "Ubiquiti"))
        return "Ubiquiti";
    return NULL;
}

void health_tls_blockblame(const X509 *leaf, const char *issuer)
{
    if (!leaf) {
        health_clear(HEALTH_TLS_BLOCKBLAME);
        return;
    }
    GENERAL_NAMES *names = X509_get_ext_d2i(leaf, NID_subject_alt_name, NULL, NULL);
    const char *manufacturer = match(issuer, names);
    GENERAL_NAMES_free(names);
    if (manufacturer)
        health_set(HEALTH_TLS_BLOCKBLAME, manufacturer);
    else
        health_clear(HEALTH_TLS_BLOCKBLAME);
}
