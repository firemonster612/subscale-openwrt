/* OpenSSL-backed P-256 keys, ACME ES256 signatures and certificate requests. */
#ifndef SUBSCALE_ACME_CRYPTO_H
#define SUBSCALE_ACME_CRYPTO_H
#include <openssl/types.h>
#include <stddef.h>
#include <stdint.h>
enum {
    ACME_ACCOUNT_KEY_MAX = 1024,
    ACME_CSR_MAX = 1024,
    ACME_JWS_MAX = 4096,
    ACME_URL_MAX = 512,
    ACME_DOMAIN_MAX = 256
};
EVP_PKEY *acme_key_new(void);
EVP_PKEY *acme_pem_read(const char *pem, size_t len);
EVP_PKEY *acme_key_read(const char *pem, size_t len);
size_t acme_key_pem(EVP_PKEY *key, char out[ACME_ACCOUNT_KEY_MAX]);
/* Base64url without padding; returns 0 if cap cannot include the terminator. */
size_t acme_base64(char *out, size_t cap, const void *data, size_t len);
int acme_jwk(EVP_PKEY *key, char out[160]);
/* SHA-256 of the key authorization "token.thumbprint" (RFC 8555 section 8.1). */
int acme_key_authorization(EVP_PKEY *key, const char *token, uint8_t digest[32]);
int acme_dns_record(EVP_PKEY *key, const char *token, char out[44]);
struct acme_sign {
    EVP_PKEY *key;
    const char *nonce, *url, *kid, *payload;
};
/* A NULL kid signs with the public JWK for account lookup/registration. */
size_t acme_jws(const struct acme_sign *s, char out[ACME_JWS_MAX]);
size_t acme_csr(EVP_PKEY *key, const char *domain, uint8_t out[ACME_CSR_MAX]);
/* subjectAltName with domain, plus its base for a wildcard. */
struct X509_extension_st *acme_san(const char *domain);
#endif
