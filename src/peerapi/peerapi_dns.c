/* Decode PeerAPI DoH queries, apply name restrictions and forward via local DNS.
 * Behavior follows ipn/ipnlocal/peerapi.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _DEFAULT_SOURCE
#include "base/ascii.h"
#include "base/base64.h"
#include "base/bytes.h"
#include "base/dnsmsg.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/url.h"
#include "conn25/conn25.h"
#include "dns/dns.h"
#include "engine/engine.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "peerapi/peerapi_internal.h"
#include "prefs/ipn_prefs.h"
#include "proto/http1.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/socket.h>

/* Go JSON escapes each input byte into at most six bytes. TXT length octets
 * also cover the three bytes per string for quotes and a separator; address
 * records expand less. Reserve brackets and the trailing newline. */
enum {
    DNS_PRETTY_MAX = 6 * DNS_MAX_ANSWER + 3,
    /* handleDNSQuery's arbitraryTimeout for one query. */
    PEERAPI_DNS_QUERY_MS = 5000
};

_Static_assert((size_t)DNS_MAX_ANSWER <= PEERAPI_COPY_LIMIT, "DNS answers fit PeerAPI replies");

void peerapi_dns_header(struct peerapi_conn *c, const char *name, const char *value)
{
    if (!strcmp(name, "content-type"))
        c->dns.message = !strcmp(value, "application/dns-message");
}

/* A forwarded DNS query can outlive its HTTP request. */
void peerapi_cancel_pending(struct peerapi_conn *c)
{
    engine_peer_dns_cancel(c);
}

static int decode_query(struct peerapi_conn *c, const char *s)
{
    char encoded[HTTP1_LINE_MAX + 4];
    size_t len = 0;
    for (; *s; s++) {
        if (*s == '\r' || *s == '\n')
            continue;
        if (*s == '+' || *s == '/' || *s == '=')
            return -1;
        char ch = (char)*s;
        if (ch == '-')
            ch = '+';
        else if (ch == '_')
            ch = '/';
        encoded[len++] = ch;
    }
    if (len % 4 == 1)
        return -1;
    while (len % 4)
        encoded[len++] = '=';
    return base64_decode(c->buf, sizeof c->buf, encoded, len, &c->used);
}
static int name_allowed(const char *name)
{
    const struct netmap *map = peerapi_current_map();
    const struct nm_dns *dns = netmap_at(map, netmap_state(map)->dns);
    size_t n = strlen(name);
    for (const struct nm_text *t = dns ? netmap_first(map, dns->exit_filtered) : NULL; t;
         t = netmap_next(map, t)) {
        const char *bad = netmap_string(map, t->value);
        size_t len = strlen(bad);
        if (!len)
            continue;
        if (*bad == '.') {
            if (len && bad[len - 1] == '.')
                len--;
            size_t end = n && name[n - 1] == '.' ? n - 1 : n;
            if (len <= end && !memcmp(name + end - len, bad, len))
                return 0;
        } else if (!strcmp(name, bad))
            return 0;
    }
    return 1;
}
static void pretty_reply(struct peerapi_conn *c, const uint8_t *p, size_t n)
{
    size_t cap = 6 * n + 3;
    char *text = cap <= DNS_PRETTY_MAX
        ? mmap(NULL, cap, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)
        : MAP_FAILED;
    char name[DNSMSG_NAME_MAX + 1];
    if (text == MAP_FAILED)
        goto invalid;
    struct json_w w;
    json_w_init(&w, text, cap - 1);
    unsigned code = be16(p + 2) & DNSMSG_FLAG_RCODE;
    if (code) {
        static const char *const codes[] = {"RCodeSuccess",        "RCodeFormatError",
                                            "RCodeServerFailure",  "RCodeNameError",
                                            "RCodeNotImplemented", "RCodeRefused"};
        char error[80];
        fmt(error, sizeof error, "DNS RCode = %s", code < 6 ? codes[code] : "unknown");
        json_obj(&w);
        json_key_str(&w, "Error", error);
        json_obj_end(&w);
    } else {
        size_t off;
        if (dnsmsg_skip_questions(p, n, &off))
            goto invalid;
        int found = 0;
        for (unsigned i = 0; i < be16(p + 6); i++) {
            struct dnsmsg_record rr;
            if (dnsmsg_record(p, n, &off, name, &rr))
                goto invalid;
            const uint8_t *data = p + rr.data;
            if (rr.class == DNSMSG_CLASS_INET &&
                ((rr.type == DNSMSG_TYPE_A && rr.len == 4) ||
                 (rr.type == DNSMSG_TYPE_AAAA && rr.len == 16))) {
                struct netaddr ip = {.family = rr.type == DNSMSG_TYPE_A ? AF_INET : AF_INET6};
                memcpy(ip.ip, data, rr.len);
                netaddr_format(&ip, name, sizeof name);
                if (!found++)
                    json_arr(&w);
                json_str(&w, name, strlen(name));
            } else if (rr.class == DNSMSG_CLASS_INET && rr.type == DNSMSG_TYPE_TXT)
                for (size_t j = 0; j < rr.len;) {
                    size_t bytes = data[j++];
                    if (bytes > rr.len - j)
                        goto invalid;
                    if (!found++)
                        json_arr(&w);
                    json_str(&w, (const char *)data + j, bytes);
                    j += bytes;
                }
        }
        if (found)
            json_arr_end(&w);
        else
            json_null(&w);
    }
    if (w.overflow)
        goto invalid;
    text[w.len++] = '\n';
    peerapi_reply_owned(c, "application/json", (struct peerapi_mapping){text, cap}, w.len);
    return;
invalid:
    if (text != MAP_FAILED)
        munmap(text, cap);
    peerapi_error(c, 500, "DNS forwarding error");
}
static void resolved(void *ctx, const uint8_t *p, size_t n)
{
    struct peerapi_conn *c = ctx;
    if (n < DNSMSG_HEADER) {
        metric_inc(DNS_EXIT_FORWARD);
        peerapi_error(c, 500, "DNS forwarding error");
        return;
    }
    peerapi_appc_observe(p, n);
    if (c->dns.pretty)
        pretty_reply(c, p, n);
    else
        peerapi_reply(c, 200, "application/dns-message", p, n);
}
static const char *doh_query(struct peerapi_conn *c)
{
    if (!strcmp(c->method, "POST"))
        return c->dns.message ? NULL : "unexpected Content-Type";
    if (strcmp(c->method, "GET") != 0)
        return "bad HTTP method";
    char value[HTTP1_LINE_MAX], type[HTTP1_LINE_MAX];
    const char *dns = url_query(c->query, "dns", value, sizeof value);
    const char *error = NULL;
    if (!dns || !*dns)
        error = "missing ‘dns’ parameter; try '?dns=' (DoH standard) or "
                "use '?q=<name>' for JSON debug mode";
    else if (decode_query(c, dns))
        error = "invalid 'dns' base64 encoding";
    if (!error)
        return NULL;
    const char *name = url_query(c->query, "q", value, sizeof value);
    if (!name || !*name)
        return error;
    const char *t = url_query(c->query, "t", type, sizeof type);
    unsigned kind = DNSMSG_TYPE_A;
    if (t && !strcasecmp(t, "aaaa"))
        kind = DNSMSG_TYPE_AAAA;
    else if (t && !strcasecmp(t, "txt"))
        kind = DNSMSG_TYPE_TXT;
    size_t len = strlen(name);
    if (len > DNSMSG_NAME_MAX + 1)
        return "invalid name in ‘q’ parameter";
    for (const char *p = name; *p;) {
        size_t label = strcspn(p, ".");
        if (!label || label > 63)
            return "invalid name in ‘q’ parameter";
        p += label;
        if (*p)
            p++;
    }
    c->used = dnsmsg_query(c->buf, 1, name, kind);
    c->dns.pretty = 1;
    return c->used ? NULL : "invalid name in ‘q’ parameter";
}
void peerapi_dns(struct peerapi_conn *c)
{
    int unrestricted = peerapi_dns_allowed(c);
    const struct conn25_app *app = NULL;
    if (UTS_HAS_CONN25 && !unrestricted) {
        const struct ipn_prefs *prefs = peerapi_current_prefs();
        if (prefs && prefs->app_connector.advertise)
            app = conn25_dns_app(peerapi_current_map(), &c->remote, c->query);
    }
    if (!unrestricted && !app) {
        peerapi_error(c, 403, "DNS access denied");
        return;
    }
    const char *error = doh_query(c);
    if (error) {
        peerapi_error(c, 400, error);
        return;
    }
    metric_inc(DNS_EXIT_QUERY);
    char name[DNSMSG_NAME_MAX + 2];
    size_t off = DNSMSG_HEADER;
    if (c->used < DNSMSG_HEADER || (be16(c->buf + 2) & DNSMSG_FLAG_QR) || be16(c->buf + 4) != 1 ||
        dnsmsg_name(c->buf, c->used, &off, name) || c->used - off < 4) {
        peerapi_error(c, 500, "DNS forwarding error");
        return;
    }
    size_t len = strlen(name);
    name[len++] = '.';
    name[len] = 0;
    for (size_t i = 0; i < len; i++)
        if (ascii_is_upper(name[i]))
            name[i] += 'a' - 'A';
    if (!name_allowed(name) || (app && !conn25_dns_name_allowed(app, name))) {
        metric_inc(DNS_EXIT_NAME);
        /* marshalResponse (net/dns/resolver/tsdns.go:1203-1208) packs the query's own
         * header: QR and AA set, opcode, TC, RD, RA, AD and CD kept, RA also when RD
         * is set, RCODE REFUSED; dnsmessage drops the Z bit (message.go:345-369). */
        c->buf[3] = (uint8_t)((c->buf[3] & 0xb0) | (c->buf[2] & 1) << 7 | 5);
        c->buf[2] = (uint8_t)(0x84 | (c->buf[2] & 0x7b));
        memset(c->buf + 6, 0, 6);
        resolved(c, c->buf, off + 4);
        return;
    }
    c->pending = 1;
    loop_timer_set(&c->timer, PEERAPI_DNS_QUERY_MS);
    if (engine_peer_dns(c->buf, c->used, resolved, c))
        peerapi_error(c, 500, "DNS forwarding error");
}
