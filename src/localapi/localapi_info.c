/* Read-only netmap information and the GUI visibility no-op.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/lit.h"
#include "base/sock.h"
#include "ipn/ipn.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "netmap/netmap.h"
#include "netmap/netmap_json.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

void localapi_serve_dns_config(struct localapi_req *r)
{
    const struct netmap *m = ipn_netmap();
    if (!m) {
        localapi_reply_error(r, 503, "no netmap");
        return;
    }
    struct json_w w;
    localapi_json_init(&w);
    netmap_json_dns(&w, m, netmap_at(m, netmap_state(m)->dns));
    localapi_reply_json_indented(r, 200, &w);
}
void localapi_serve_cert_domains(struct localapi_req *r)
{
    const struct netmap *m = ipn_netmap();
    const struct nm_dns *dns = m ? netmap_at(m, netmap_state(m)->dns) : NULL;
    struct json_w w;
    localapi_json_init(&w);
    if (!dns || (!dns->cert_domains.first.off && !dns->cert_domains.nonnil))
        json_null(&w);
    else {
        const char *after = NULL;
        json_arr(&w);
        for (;;) {
            const char *best = NULL;
            for (const struct nm_text *t = netmap_first(m, dns->cert_domains); t;
                 t = netmap_next(m, t)) {
                const char *s = netmap_string(m, t->value);
                if ((!after || strcmp(s, after) > 0) && (!best || strcmp(s, best) < 0))
                    best = s;
            }
            if (!best)
                break;
            /* Preserve duplicate entries while sorting without an auxiliary array. */
            for (const struct nm_text *t = netmap_first(m, dns->cert_domains); t;
                 t = netmap_next(m, t))
                if (!strcmp(best, netmap_string(m, t->value)))
                    json_str(&w, best, strlen(best));
            after = best;
        }
        json_arr_end(&w);
    }
    localapi_reply_json(r, 200, &w);
}
void localapi_serve_check_so_mark(struct localapi_req *r)
{
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    int usable = fd >= 0 && !sock_set_mark(fd, SOCK_BYPASS_MARK);
    if (fd >= 0)
        close(fd);
    struct json_w w;
    localapi_json_init(&w);
    json_obj(&w);
    json_key_bool(&w, "UseSOMark", usable || ipn_tun() < 0);
    json_obj_end(&w);
    localapi_reply_json(r, 200, &w);
}
void localapi_client_version(struct json_w *w, const char *s, size_t n)
{
    static const struct {
        char name[sizeof "UrgentSecurityUpdate"];
        uint8_t string; /* a string, else a bool */
    } fields[] = {{"RunningLatest", 0}, {"LatestVersion", 1}, {"UrgentSecurityUpdate", 0},
                  {"Notify", 0},        {"NotifyURL", 1},     {"NotifyText", 1}};
    json_obj(w);
    for (unsigned i = 0; i < sizeof fields / sizeof fields[0]; i++) {
        size_t len;
        const char *v = json_value_member(s, n, fields[i].name, &len);
        if (!v || json_value_is_null(v, len))
            continue;
        int string = fields[i].string;
        if (string ? len == 2 : len == 5 && !memcmp(v, LIT("false")))
            continue;
        if (string ? *v != '"' : len != 4 || memcmp(v, LIT("true")) != 0) {
            w->overflow = 1;
            return;
        }
        json_key(w, fields[i].name);
        json_raw(w, v, len);
    }
    json_obj_end(w);
}
const char *localapi_shown_client_version(size_t *len)
{
    const struct netmap *m = ipn_netmap();
    struct nm_str cv = m ? netmap_state(m)->client_version : (struct nm_str){0};
    *len = cv.len;
    return cv.len && ipn_current_prefs()->auto_update.check ? netmap_string(m, cv) : NULL;
}
void localapi_serve_update_check(struct localapi_req *r)
{
    const char body[] = "{\"RunningLatest\":true}\n";
    size_t len;
    const char *cv = localapi_shown_client_version(&len);
    if (!cv)
        localapi_reply_bytes(r, 200, "text/plain; charset=utf-8", body, sizeof body - 1);
    else {
        struct json_w w;
        localapi_json_init(&w);
        localapi_client_version(&w, cv, len);
        if (w.overflow || w.len >= w.cap) {
            localapi_reply_error(r, 500, "response too large");
            return;
        }
        /* The endpoint lets net/http sniff the JSON as plain text. */
        w.buf[w.len++] = '\n';
        localapi_reply_bytes(r, 200, "text/plain; charset=utf-8", w.buf, w.len);
    }
}

struct gui_request {
    struct json_path path;
};
static int gui_token(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    struct gui_request *g = ctx;
    int depth = g->path.depth;
    const char *key = g->path.key[1];
    if (depth == 1 && !strcmp(key, "IsVisible") && t != JSON_KEY && t != JSON_OBJ_END &&
        t != JSON_TRUE && t != JSON_FALSE && t != JSON_NULL)
        return 1;
    if (depth == 1 && !strcmp(key, "SessionID") && t != JSON_KEY && t != JSON_OBJ_END &&
        t != JSON_STR && t != JSON_NULL)
        return 1;
    json_path_token(&g->path, t, s, n);
    (void)truncated;
    return !depth && t != JSON_OBJ && t != JSON_NULL;
}
void localapi_serve_set_gui_visible(struct localapi_req *r)
{
    size_t n;
    const char *body = localapi_body(r, &n);
    struct gui_request g = {0};
    struct json_parser p;
    char scratch[256];
    json_init(&p, scratch, sizeof scratch, gui_token, &g);
    if (json_feed(&p, (const uint8_t *)body, n) < 0 || json_feed(&p, NULL, 0) != JSON_DONE)
        localapi_reply_error(r, 400, "invalid JSON body");
    else
        localapi_reply_bytes(r, 200, NULL, "", 0);
}
