/* Serve authorized certificate pairs and DNS changes through the LocalAPI. */
/* Ported from Tailscale v1.104.7; Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "acme/acme.h"
#include "acme/acme_crypto.h"
#include "acme/acme_order.h"
#include "acme/acme_pair.h"
#include "base/flag_duration.h"
#include "base/fmt.h"
#include "base/parse.h"
#include "base/url.h"
#include "control/control.h"
#include "ipn/ipn.h"
#include "ipn/ipn_serve.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "metrics/metrics.h"
#include "proto/json_value.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

enum cert_output {
    CERT_OUTPUT_CERT,
    CERT_OUTPUT_KEY,
    CERT_OUTPUT_PAIR,
    CERT_OUTPUT_INVALID
};
LOCALAPI_STATE(wanted_type, enum cert_output);
/* A key and certificate pair's reply body, too large for the stack. */
static char localapi_cert_pair_body[ACME_KEY_MAX + ACME_BODY_MAX];

static enum cert_output output_type(const char *want)
{
    if (!want || !*want || !strcmp(want, "cert") || !strcmp(want, "crt"))
        return CERT_OUTPUT_CERT;
    if (!strcmp(want, "key"))
        return CERT_OUTPUT_KEY;
    if (!strcmp(want, "pair"))
        return CERT_OUTPUT_PAIR;
    return CERT_OUTPUT_INVALID;
}
static int permit_cert(struct localapi_req *r)
{
    if (localapi_permit_write(r))
        return 1;
    const char *uid = getenv("TS_PERMIT_CERT_UID");
    uint64_t n;
    return uid && !parse_u64(uid, strlen(uid), 10, &n) && n == localapi_uid(r);
}
static void completed(void *ctx, const struct acme_result *result)
{
    struct localapi_req *r = ctx;
    if (result->error) {
        localapi_reply_error(r, 500, result->error);
        return;
    }
    const struct acme_pair *pair = result->pair;
    if (*wanted_type(r) == CERT_OUTPUT_CERT)
        localapi_reply_bytes(r, 200, "text/plain", pair->cert, pair->cert_len);
    else if (*wanted_type(r) == CERT_OUTPUT_KEY)
        localapi_reply_bytes(r, 200, "text/plain", pair->key, pair->key_len);
    else if (*wanted_type(r) == CERT_OUTPUT_PAIR) {
        memcpy(localapi_cert_pair_body, pair->key, pair->key_len);
        memcpy(localapi_cert_pair_body + pair->key_len, pair->cert, pair->cert_len);
        localapi_reply_bytes(r, 200, "text/plain", localapi_cert_pair_body,
                             pair->key_len + pair->cert_len);
    } else
        localapi_reply_error(r, 400, "invalid type; want \"cert\" (default), \"key\", or \"pair\"");
}
void localapi_serve_cert(struct localapi_req *r)
{
    if (!permit_cert(r)) {
        localapi_reply_error(r, 403, "cert access denied");
        return;
    }
    char value[LOCALAPI_QUERY_MAX], error[512];
    int64_t validity = 0;
    const char *text = localapi_query(r, "min_validity", value);
    if (text && *text && flag_duration_parse(text, &validity)) {
        fmt(error, sizeof error, "invalid validity parameter: time: invalid duration \"%s\"", text);
        localapi_reply_error(r, 400, error);
        return;
    }
    char type[LOCALAPI_QUERY_MAX];
    *wanted_type(r) = output_type(localapi_query(r, "type", type));
    char domain[ACME_DOMAIN_MAX];
    const char *suffix = localapi_path_rest(r);
    if (localapi_is_remote(r) ? fmt_copy(domain, sizeof domain, suffix) >= sizeof domain
                              : url_unescape(domain, sizeof domain, suffix)) {
        localapi_reply_error(r, 500, "invalid domain");
        return;
    }
    localapi_defer(r, acme_cancel);
    const struct acme_request req = {ipn_netmap(), ipn_serve_config(), domain, validity};
    acme_get(&req, completed, r);
}
static void dns_completed(void *ctx, unsigned status, const char *body, size_t len)
{
    struct localapi_req *r = ctx;
    if (status == 200) {
        metric_change(SET_DNS_ERROR, !body || !json_value_object_or_null(body, len));
        localapi_reply_bytes(r, 200, "application/json", "{}\n", 3);
        return;
    }
    char error[ACME_SET_DNS_ERROR_MAX];
    metric_inc(SET_DNS_ERROR);
    acme_set_dns_error(error, status, body, len);
    localapi_reply_member(r, 500, "error", error);
}
void localapi_serve_set_dns(struct localapi_req *r)
{
    char name[LOCALAPI_QUERY_MAX], value[LOCALAPI_QUERY_MAX];
    const char *n = localapi_form_value(r, "name", name, sizeof name),
               *v = localapi_form_value(r, "value", value, sizeof value);
    const char *err = acme_set_dns(ipn_netmap(), n ? n : "", v ? v : "", dns_completed, r);
    if (err)
        localapi_reply_member(r, 500, "error", err); /* WriteErrorJSON, as for every SetDNS error */
    else
        localapi_defer(r, control_noise_cancel);
}
