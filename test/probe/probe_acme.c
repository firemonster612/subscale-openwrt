/* Exercise account signing, CSRs, ARI and tls-alpn-01 certificates for Go verification. */
#include "acme/acme.h"
#include "acme/acme_alpn.h"
#include "acme/acme_crypto.h"
#include "acme/acme_order.h"
#include "acme/acme_pair.h"
#include "acme/acme_renew.h"
#include "base/fmt.h"
#include "base/parse.h"
#include "probe.h"
#include "proto/json_write.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <string.h>

static EVP_PKEY *key_field(const struct probe_req *r)
{
    size_t n;
    const uint8_t *pem = probe_field(r, "key", &n);
    return pem ? acme_key_read((const char *)pem, n) : NULL;
}
void probe_acme_jws(const struct probe_req *r)
{
    char token[256], nonce[256], url[ACME_URL_MAX], payload[1024], kid[ACME_URL_MAX];
    char jwk[160], record[44], jws[ACME_JWS_MAX], output[ACME_JWS_MAX + 512];
    EVP_PKEY *key = key_field(r);
    int bad = !key || !probe_text(r, "token", token, sizeof token) ||
        !probe_text(r, "nonce", nonce, sizeof nonce) || !probe_text(r, "url", url, sizeof url) ||
        !probe_text(r, "payload", payload, sizeof payload) ||
        !probe_text(r, "kid", kid, sizeof kid);
    if (bad) {
        probe_err("invalid");
        EVP_PKEY_free(key);
        return;
    }
    struct acme_sign sign = {key, nonce, url, *kid ? kid : NULL, payload};
    size_t n = acme_jws(&sign, jws);
    if (!n || acme_jwk(key, jwk) || acme_dns_record(key, token, record))
        probe_err("invalid");
    else {
        struct json_w w;
        json_w_init(&w, output, sizeof output);
        json_obj(&w);
        json_key(&w, "jws");
        json_raw(&w, jws, n);
        json_key(&w, "jwk");
        json_raw(&w, jwk, strlen(jwk));
        json_key_str(&w, "record", record);
        json_obj_end(&w);
        probe_hex((const uint8_t *)output, w.len);
    }
    EVP_PKEY_free(key);
}
void probe_csr(const struct probe_req *r)
{
    char domain[ACME_DOMAIN_MAX];
    EVP_PKEY *key = key_field(r);
    uint8_t der[ACME_CSR_MAX];
    size_t n =
        key && probe_text(r, "domain", domain, sizeof domain) ? acme_csr(key, domain, der) : 0;
    if (n)
        probe_hex(der, n);
    else
        probe_err("invalid");
    EVP_PKEY_free(key);
}
/* The renewalInfo URL a check requests for cert, then the window it reads from the reply. */
void probe_acme_ari(const struct probe_req *r)
{
    static struct acme_pair pair;
    static struct acme_order order;
    size_t cn, sn, bn;
    const uint8_t *cert = probe_field(r, "cert", &cn), *status = probe_field(r, "status", &sn),
                  *body = probe_field(r, "hex", &bn);
    const char *dir =
        "{\"newNonce\":\"http://ca/nonce\",\"newAccount\":\"http://ca/account\","
        "\"newOrder\":\"http://ca/new-order\",\"renewalInfo\":\"http://ca/renewal-info\"}";
    uint64_t code;
    struct acme_action a;
    if (!cert || cn > sizeof pair.cert || !status || !body ||
        parse_u64((const char *)status, sn, 10, &code)) {
        probe_err("invalid");
        return;
    }
    memcpy(pair.cert, cert, cn);
    pair.cert_len = cn;
    const struct acme_response d = {200, dir, "nonce", NULL, strlen(dir), 0},
                               w = {(unsigned)code, (const char *)body, NULL, NULL, bn, 0};
    char output[ACME_URL_MAX + ACME_CERT_ID_MAX + 64];
    struct acme_previous previous;
    const struct acme_order_start start = {.directory = "http://ca/directory",
                                           .domain = "node.ts.net",
                                           .previous = &previous,
                                           .check_only = 1};
    if (acme_previous(&pair, &previous) || acme_order_init(&order, &start)) {
        probe_err("invalid");
        return;
    }
    if (acme_order_take_action(&order, &a) || acme_order_advance(&order, &d) ||
        acme_order_take_action(&order, &a)) {
        probe_err("invalid");
        return;
    }
    size_t len = fmt(output, sizeof output, "%s\n", a.url);
    if (acme_order_advance(&order, &w) || acme_order_take_action(&order, &a) ||
        a.kind != ACME_CHECK) {
        probe_err("invalid");
        return;
    }
    if (order.ari)
        len += fmt(output + len, sizeof output - len, "%lld %lld", (long long)order.window[0],
                   (long long)order.window[1]);
    else
        len += fmt(output + len, sizeof output - len, "none");
    probe_hex((const uint8_t *)output, len);
}
void probe_tls_alpn_cert(const struct probe_req *r)
{
    char token[256], domain[ACME_DOMAIN_MAX];
    uint8_t digest[32];
    X509 *cert;
    EVP_PKEY *challenge, *key = key_field(r);
    unsigned char *der = NULL;
    int n = key && probe_text(r, "token", token, sizeof token) &&
            probe_text(r, "domain", domain, sizeof domain) &&
            !acme_key_authorization(key, token, digest) && !acme_alpn_publish(domain, digest) &&
            acme_alpn_cert(domain, &cert, &challenge)
        ? i2d_X509(cert, &der)
        : 0;
    if (n > 0)
        probe_hex(der, (size_t)n);
    else
        probe_err("invalid");
    OPENSSL_free(der);
    acme_alpn_clear();
    EVP_PKEY_free(key);
}
