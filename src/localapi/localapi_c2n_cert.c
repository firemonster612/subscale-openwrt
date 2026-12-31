/* The c2n TLS certificate status: the cached certificate for a domain, without fetching or
 * renewing it (acme). Ported from Tailscale feature/acme/c2n.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "acme/acme_pair.h"
#include "acme/acme_store.h"
#include "base/fmt.h"
#include "localapi/localapi_c2n.h"
#include "proto/json_write.h"

/* The pair a request reads, too large for the stack. */
static struct acme_pair localapi_c2n_cert_pair;

/* The cached certificate for ?domain=, without fetching or renewing it. */
void localapi_c2n_cert_status(const struct localapi_c2n_req *q, struct localapi_c2n_res *r)
{
    const char *err = acme_store_open();
    if (err) {
        localapi_c2n_error(r, 500, err);
        return;
    }
    char domain[256];
    if (!localapi_c2n_form(q, "domain", domain, sizeof domain) || !*domain) {
        localapi_c2n_error(r, 400, "no 'domain'");
        return;
    }
    enum acme_cache cache = acme_store_read_open(domain, &localapi_c2n_cert_pair, &err);
    struct json_w *w = localapi_c2n_json(r);
    json_obj(w);
    if (cache == ACME_CACHE_MISS) {
        json_key_str(w, "Error", "no certificate");
        json_key_bool(w, "Missing", 1);
    } else if (cache == ACME_CACHE_EXPIRED) {
        json_key_str(w, "Error", "cert expired");
        json_key_bool(w, "Expired", 1);
    } else if (cache == ACME_CACHE_ERROR)
        json_key_str(w, "Error", err);
    else {
        char text[64];
        json_key_bool(w, "Valid", 1);
        fmt_time(text, sizeof text, localapi_c2n_cert_pair.not_before, 0, 0);
        json_key_str(w, "NotBefore", text);
        fmt_time(text, sizeof text, localapi_c2n_cert_pair.not_after, 0, 0);
        json_key_str(w, "NotAfter", text);
    }
    json_obj_end(w);
    localapi_c2n_json_end(r);
}
