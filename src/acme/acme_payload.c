/* Build the ACME request bodies that come from the order's domain and key. */
#include "acme/acme_payload.h"
#include "acme/acme_crypto.h"
#include "base/fmt.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>

static void identifier(struct json_w *w, const char *domain)
{
    json_obj(w);
    json_key_str(w, "type", "dns");
    json_key_str(w, "value", domain);
    json_obj_end(w);
}
void acme_payload_new_order(char *out, size_t cap, const char *domain, const char *replaces)
{
    struct json_w w;
    const char *base = acme_base_domain(domain);
    json_w_init(&w, out, cap - 1);
    json_obj(&w);
    json_key(&w, "identifiers");
    json_arr(&w);
    identifier(&w, domain);
    if (base != domain)
        identifier(&w, base);
    json_arr_end(&w);
    if (*replaces)
        json_key_str(&w, "replaces", replaces);
    json_obj_end(&w);
    out[w.len] = 0;
}
int acme_payload_finalize(char *out, size_t cap, EVP_PKEY *key, const char *domain)
{
    uint8_t der[ACME_CSR_MAX];
    char csr[4 * ((ACME_CSR_MAX + 2) / 3) + 1];
    size_t len = acme_csr(key, domain, der);
    if (!len || !acme_base64(csr, sizeof csr, der, len))
        return -1;
    fmt(out, cap, "{\"csr\":\"%s\"}", csr);
    return 0;
}
