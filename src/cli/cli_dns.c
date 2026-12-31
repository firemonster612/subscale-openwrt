/* DNS CLI handlers and status JSON, after cmd/tailscale/cli/dns*.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "cli/cli_dns.h"
#include "base/ascii.h"
#include "base/base64.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/url.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_out.h"
#include "cli/cli_scratch.h"
#include "cli/cli_status.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>

static int failed(const char *prefix)
{
    return cli_fail("%s: %s", prefix, cli_error_text());
}

void cli_dns_resolvers_json(struct json_w *w, struct cli_json_view list)
{
    size_t cursor = 0;
    struct cli_json_view r;
    json_arr(w);
    while ((r = cli_json_item(list, &cursor)).json) {
        struct cli_json_view addr = cli_json_get(r, "Addr"),
                             bootstrap = cli_json_get(r, "BootstrapResolution");
        json_obj(w);
        json_key(w, "Addr");
        json_raw(w, addr.json ? addr.json : "\"\"", addr.json ? addr.len : 2);
        if (bootstrap.json && bootstrap.len > 2 && *bootstrap.json == '[') {
            json_key(w, "BootstrapResolution");
            json_raw(w, bootstrap.json, bootstrap.len);
        }
        json_obj_end(w);
    }
    json_arr_end(w);
}
static void copy_field(struct json_w *w, struct cli_json_view src, const char *key)
{
    struct cli_json_view v = cli_json_get(src, key);
    if (v.json && *v.json != 'n') {
        json_key(w, key);
        json_raw(w, v.json, v.len);
    }
}
static void resolver_field(struct json_w *w, struct cli_json_view src, const char *key)
{
    struct cli_json_view v = cli_json_get(src, key);
    if (v.json && *v.json == '[' && v.len > 2) {
        json_key(w, key);
        cli_dns_resolvers_json(w, v);
    }
}
static void routes(struct json_w *w, struct cli_json_view cfg)
{
    struct cli_json_view list = cli_json_get(cfg, "Routes");
    json_key(w, "SplitDNSRoutes");
    json_obj(w);
    size_t cursor = 0;
    char key[256];
    struct cli_json_view p;
    while ((p = cli_json_next(list, &cursor, key, sizeof key)).json) {
        if (*p.json != '[' || p.len <= 2)
            continue;
        json_key(w, key);
        cli_dns_resolvers_json(w, p);
    }
    json_obj_end(w);
}
/* The smallest domain in list that sorts after `after` (any, when after is NULL): its JSON,
 * with its text in best; {0} when none is left. */
static struct cli_json_view next_domain(struct cli_json_view list, const char *after,
                                        char best[256])
{
    size_t cursor = 0;
    struct cli_json_view p, chosen = {0};
    char text[256];
    while ((p = cli_json_item(list, &cursor)).json) {
        if (json_value_string(p.json, p.len, text, sizeof text))
            continue;
        if ((!after || strcmp(text, after) > 0) && (!chosen.json || strcmp(text, best) < 0)) {
            memcpy(best, text, strlen(text) + 1);
            chosen = p;
        }
    }
    return chosen;
}
/* SearchDomains, sorted as Go sorts strings, duplicates kept. A selection sort: each pass
 * writes the next domain once per copy, so a short list needs no buffer of its own. */
static void domains(struct json_w *w, struct cli_json_view cfg)
{
    struct cli_json_view list = cli_json_get(cfg, "Domains");
    if (!list.json || *list.json != '[')
        return;
    json_key(w, "SearchDomains");
    json_arr(w);
    char last[256], best[256], text[256];
    const char *after = NULL;
    struct cli_json_view chosen, p;
    while ((chosen = next_domain(list, after, best)).json) {
        size_t cursor = 0;
        while ((p = cli_json_item(list, &cursor)).json)
            if (!json_value_string(p.json, p.len, text, sizeof text) && !strcmp(text, best))
                json_raw(w, chosen.json, chosen.len);
        memcpy(last, best, strlen(best) + 1);
        after = last;
    }
    json_arr_end(w);
}
/* dns status --json's object: TailscaleDNS from prefs, then, when the node has a tailnet,
 * CurrentTailnet from status, the DNS config's resolvers, routes, domains and lists, and
 * the OS's DNS configuration. 0, or cli_fail's 1. */
static int status_json(struct json_w *w)
{
    /* Lists copied only when not empty, and lists copied whenever present and not null. */
    static const struct {
        const char *name;
        uint8_t always;
    } lists[] = {
        {"Nameservers", 0}, {"CertDomains", 1}, {"ExtraRecords", 0}, {"ExitNodeFilteredSet", 1}};
    struct lc_response r, prefs;
    if (lc_get(cli_status_path(CLI_STATUS_WITH_PEERS), &r))
        return 1;
    /* Prefs go to their own buffer, so status stays readable in the shared one. */
    char prefs_json[IPN_PREFS_INDENTED + 1], self[256];
    if (lc_get_into("/localapi/v0/prefs", prefs_json, sizeof prefs_json, &prefs))
        return 1;
    struct cli_json_view status = lc_json(&r), tail = cli_json_get(status, "CurrentTailnet");
    json_obj(w);
    json_key_bool(w, "TailscaleDNS", cli_json_true(cli_json_get(lc_json(&prefs), "CorpDNS")));
    if (!tail.json || *tail.json != '{') {
        json_obj_end(w);
        return 0;
    }
    cli_json_text(cli_json_get(status, "Self"), "DNSName", self, sizeof self);
    json_key(w, "CurrentTailnet");
    json_obj(w);
    copy_field(w, tail, "MagicDNSEnabled");
    struct cli_json_view suffix = cli_json_get(tail, "MagicDNSSuffix");
    if (suffix.json && suffix.len > 2)
        copy_field(w, tail, "MagicDNSSuffix");
    if (*self)
        json_key_str(w, "SelfDNSName", self);
    json_obj_end(w);
    if (lc_get("/localapi/v0/dns-config", &r))
        return failed("failed to fetch DNS config");
    struct cli_json_view cfg = {r.body, r.len};
    resolver_field(w, cfg, "Resolvers");
    routes(w, cfg);
    resolver_field(w, cfg, "FallbackResolvers");
    domains(w, cfg);
    for (unsigned i = 0; i < sizeof lists / sizeof lists[0]; i++) {
        struct cli_json_view v = cli_json_get(cfg, lists[i].name);
        if (lists[i].always || (v.json && v.len > 2))
            copy_field(w, cfg, lists[i].name);
    }
    if (!UTS_HAS_DNS) {
        json_key_str(w, "SystemDNSError", "feature not included in this build");
    } else if (lc_get("/localapi/v0/dns-osconfig", &r)) {
        const char *error = cli_error_text();
        json_key_str(w, "SystemDNSError",
                     strstr(error, "not supported") ? "not supported on this platform" : error);
    } else {
        json_key(w, "SystemDNS");
        json_raw(w, r.body, r.len);
    }
    json_obj_end(w);
    return 0;
}
int cli_dns_status(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    enum cli_dns_detail detail = cli_flag_bool("all", 0) ? CLI_DNS_ALL : CLI_DNS_BASIC;
    struct json_w w;
    cli_json_body_take(&w);
    int code = status_json(&w);
    if (!code) {
        int json = cli_flag_bool("json", 0);
        if (w.overflow || (json && cli_out_indented(w.buf, w.len, "")))
            code = cli_fail("DNS status response too large");
        else if (json)
            cli_out(LIT("\n"));
        else
            cli_dns_status_text((struct cli_json_view){w.buf, w.len}, detail);
    }
    cli_json_body_give();
    return code;
}
static int query_args(int argc, char **argv)
{
    if (!argc)
        return cli_fail("missing required argument: name");
    char flags[CLI_ERROR_MAX] = "";
    for (int i = 1; i < argc; i++)
        if (argv[i][0] == '-') {
            size_t n = strlen(flags);
            fmt(flags + n, sizeof flags - n, "%s%s", n ? ", " : "", argv[i]);
        }
    if (*flags)
        return cli_fail("unexpected flags after query name: %s; see 'tailscale dns query --help'",
                        flags);
    if (argc > 2) {
        for (int i = 2; i < argc; i++) {
            size_t n = strlen(flags);
            fmt(flags + n, sizeof flags - n, "%s%s", n ? " " : "", argv[i]);
        }
        return cli_fail("unexpected extra arguments: %s", flags);
    }
    return 0;
}

int cli_dns_query(int argc, char **argv)
{
    if (query_args(argc, argv))
        return 1;
    if (!UTS_HAS_DNS)
        return cli_fail("failed to query DNS: feature not included in this build");
    enum cli_dns_format format = cli_flag_bool("json", 0) ? CLI_DNS_JSON : CLI_DNS_TEXT;
    char type[256], escaped[1536], path[2048];
    fmt_copy(type, sizeof type, argc > 1 ? argv[1] : "A");
    for (char *p = type; *p; p++)
        *p = ascii_to_upper(*p);
    if (url_escape(escaped, sizeof escaped, argv[0]))
        return cli_fail("DNS query name too long");
    fmt(path, sizeof path, "/localapi/v0/dns-query?name=%s&type=%s", escaped, type);
    struct lc_response r;
    if (lc_get(path, &r))
        return failed("failed to query DNS");
    struct cli_json_view response = lc_json(&r), bytes = cli_json_get(response, "Bytes");
    struct cli_dns_query_scratch *q = cli_scratch_take();
    size_t len;
    int code;
    if (!bytes.json || bytes.len < 2 || *bytes.json != '"' ||
        base64_decode(q->wire, sizeof q->wire, bytes.json + 1, bytes.len - 2, &len))
        code = cli_fail("failed to parse DNS response: insufficient data for base length type");
    else {
        struct cli_dns_result result = {argv[0], type, cli_json_get(response, "Resolvers"),
                                        q->wire, len,  q->body};
        code = cli_dns_print_query(&result, format);
    }
    cli_scratch_give();
    return code;
}
