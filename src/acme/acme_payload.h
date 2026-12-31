/* The bodies an ACME order builds from its domain: newOrder's identifiers and finalize's
 * certificate request. */
#ifndef SUBSCALE_ACME_PAYLOAD_H
#define SUBSCALE_ACME_PAYLOAD_H
#include "base/lit.h"
#include <openssl/types.h>
#include <stddef.h>
#include <string.h>
/* The name a wildcard domain covers, or domain itself. */
static inline const char *acme_base_domain(const char *domain)
{
    return strncmp(domain, LIT("*.")) ? domain : domain + 2;
}
/* newOrder's body into out, NUL-terminated and cut to fit: domain, its wildcard base, and
 * replaces (the ARI CertID of the certificate it renews) unless that is empty. */
void acme_payload_new_order(char *out, size_t cap, const char *domain, const char *replaces);
/* finalize's body into out: a certificate request for domain signed with key. 0, or -1. */
int acme_payload_finalize(char *out, size_t cap, EVP_PKEY *key, const char *domain);
#endif
