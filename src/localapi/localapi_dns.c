/* LocalAPI DNS diagnostics, after ipn/localapi/localapi.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/ascii.h"
#include "base/dnsmsg.h"
#include "base/fmt.h"
#include "base/url.h"
#include "conn25/conn25.h"
#include "dns/dns_debug.h"
#include "dns/dns_fwd.h"
#include "dns/dns_limits.h"
#include "ipn/ipn.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "proto/http1.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>

/* The name a deferred query asked for, kept while the query runs. */
struct dns_query {
    char name[LOCALAPI_QUERY_MAX];
};
LOCALAPI_STATE(dns_query_of, struct dns_query);
struct dns_answer {
    const uint8_t *wire;
    size_t len;
    const char *name;
};

void localapi_serve_dns_osconfig(struct localapi_req *r)
{
    if (!ipn_tun()) {
        localapi_reply_error(r, 500, DNS_OSCONFIG_UNSUPPORTED);
        return;
    }
    struct json_w w;
    localapi_json_init(&w);
    const char *err = dns_debug_osconfig(&w);
    if (err)
        localapi_reply_error(r, 500, err);
    else
        localapi_reply_json(r, 200, &w);
}
static void dns_answer_json(struct json_w *w, const void *ctx)
{
    const struct dns_answer *a = ctx;
    json_obj(w);
    json_key(w, "Bytes");
    json_base64(w, a->wire, a->len, JSON_BASE64_STD);
    json_key(w, "Resolvers");
    dns_debug_resolvers(w, a->name);
    json_obj_end(w);
}

static const struct localapi_document dns_reply = {
    .write = dns_answer_json,
    .max = 4 * ((DNS_MAX_ANSWER + 2) / 3) + 6 * (DNS_NETMAP_CAP + DNS_OS_BASE_RESERVE),
    .ending = JSON_WINDOW_NEWLINE,
};

static void dns_result(void *ctx, const uint8_t *p, size_t n)
{
    struct localapi_req *r = ctx;
    if (!n) {
        char error[600];
        dns_debug_timeout(error, sizeof error, dns_query_of(r)->name);
        localapi_reply_error(r, 500, error);
        return;
    }
    p = conn25_dns_rewrite(p, &n);
    struct dns_answer a = {p, n, dns_query_of(r)->name};
    localapi_reply_document(r, &dns_reply, &a);
}
static void dns_error(void *ctx, const char *message)
{
    localapi_reply_error(ctx, 500, message);
}

void localapi_serve_dns_query(struct localapi_req *r)
{
    char name[HTTP1_LINE_MAX] = "", type[LOCALAPI_QUERY_MAX] = "";
    const char *query = localapi_query_text(r);
    (void)url_form_value(query, strlen(query), "name", name, sizeof name);
    localapi_query(r, "type", type);
    char *s = type;
    while (ascii_is_space(*s))
        s++;
    size_t n = strlen(s);
    while (n && ascii_is_space(s[n - 1]))
        s[--n] = 0;
    for (char *p = s; *p; p++)
        if (ascii_is_lower(*p))
            *p += 'A' - 'a';
    unsigned qt = *type ? dnsmsg_type_parse(s) : 1;
    if (!qt) {
        char error[320];
        fmt(error, sizeof error, "unknown DNS message type: %s", s);
        localapi_reply_error(r, 400, error);
        return;
    }
    char error[600];
    if (dnsmsg_fqdn_error(error, sizeof error, name)) {
        localapi_reply_error(r, 500, error);
        return;
    }
    fmt_copy(dns_query_of(r)->name, sizeof dns_query_of(r)->name, name);
    localapi_defer(r, dns_fwd_cancel);
    struct dns_fwd_completion completion = {
        .done = dns_result, .ctx = r, .report_error = dns_error};
    const char *err = dns_debug_query(name, qt, completion);
    if (err)
        localapi_reply_error(r, 500, err);
}
