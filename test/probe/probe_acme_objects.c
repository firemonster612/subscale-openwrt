/* Parse recorded ACME objects through the production order flow for the Go oracle. */
#include "acme/acme_order.h"
#include "base/fmt.h"
#include "probe.h"
#include <openssl/evp.h>
#include <string.h>

static int feed(struct acme_order *o, const char *body, size_t len)
{
    const struct acme_response r = {200, body, "nonce", "http://ca/order", len, 0};
    struct acme_action a;
    return acme_order_advance(o, &r) || acme_order_take_action(o, &a);
}
void probe_acme_object(const struct probe_req *r)
{
    size_t kn, n, kindlen;
    const uint8_t *pem = probe_field(r, "key", &kn), *kind = probe_field(r, "kind", &kindlen),
                  *document = probe_field(r, "hex", &n);
    EVP_PKEY *key = pem ? acme_key_read((const char *)pem, kn) : NULL;
    static struct acme_order order;
    struct acme_action a;
    const struct acme_order_start start = {
        .directory = "http://ca/directory", .domain = "node.ts.net", .account = key, .key = key};
    if (!key || !kind || kindlen != 1 || kind[0] > 2 || !document ||
        acme_order_init(&order, &start) || acme_order_take_action(&order, &a)) {
        EVP_PKEY_free(key);
        probe_err("invalid");
        return;
    }
    const char *dir = "{\"newNonce\":\"http://ca/nonce\",\"newAccount\":\"http://ca/"
                      "account\",\"newOrder\":\"http://ca/new-order\"}";
    const char *account = "{\"status\":\"valid\"}";
    const char *pending = "{\"status\":\"pending\",\"authorizations\":[\"http://ca/"
                          "authz\"],\"finalize\":\"http://ca/finalize\"}";
    int bad = 0;
    if (kind[0])
        bad = feed(&order, dir, strlen(dir)) || feed(&order, account, strlen(account));
    if (!bad && kind[0] == 2)
        bad = feed(&order, pending, strlen(pending));
    if (!bad)
        bad = feed(&order, (const char *)document, n);
    char output[ACME_URL_MAX * 4 + ACME_DOMAIN_MAX + 64];
    size_t len = 0;
    if (!bad && kind[0] == 0)
        len = fmt(output, sizeof output, "%s\n%s\n%s", order.new_nonce, order.new_account,
                  order.new_order);
    if (!bad && kind[0] == 1) {
        len = fmt(output, sizeof output, "%s", order.finalize);
        for (unsigned i = 0; i < order.auth_count; i++)
            len += fmt(output + len, sizeof output - len, "\n%s", order.authz[i]);
    }
    if (!bad && kind[0] == 2)
        len = fmt(output, sizeof output, "%s\n%s\n%s", order.challenge, order.dns_name,
                  order.dns_value);
    if (bad)
        probe_err("invalid");
    else
        probe_hex((const uint8_t *)output, len);
    EVP_PKEY_free(key);
}
