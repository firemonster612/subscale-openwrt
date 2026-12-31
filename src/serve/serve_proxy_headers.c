/* Write proxy headers and emit authenticated Serve identity headers.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/ascii.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/utf8.h"
#include "netmap/netmap.h"
#include "netmap/netmap_grants.h"
#include "proto/json_write.h"
#include "serve/serve_http_internal.h"
#include "serveconfig/serve_config.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>

/* The fields only Serve sets on a proxied request, as addTailscaleIdentityHeaders and
 * addAppCapabilitiesHeader set them. Serve emits them only through this table, and
 * serve_proxy_identity_field drops every name in it from the client's request, so no
 * field can be emitted without also being stripped. */
enum identity_field {
    IDENTITY_USER_LOGIN,
    IDENTITY_USER_NAME,
    IDENTITY_PROFILE_PIC,
    IDENTITY_HEADERS_INFO,
    /* The fields above also lose their '_' spellings (docs/parity/serve.md); these do not. */
    IDENTITY_FUNNEL_REQUEST,
    IDENTITY_APP_CAPABILITIES,
    IDENTITY_FIELDS
};
static const char *const identity_names[IDENTITY_FIELDS] = {
    [IDENTITY_USER_LOGIN] = "Tailscale-User-Login",
    [IDENTITY_USER_NAME] = "Tailscale-User-Name",
    [IDENTITY_PROFILE_PIC] = "Tailscale-User-Profile-Pic",
    [IDENTITY_HEADERS_INFO] = "Tailscale-Headers-Info",
    [IDENTITY_FUNNEL_REQUEST] = "Tailscale-Funnel-Request",
    [IDENTITY_APP_CAPABILITIES] = "Tailscale-App-Capabilities"};

int serve_proxy_identity_field(const char *name)
{
    char dashed[32] = "";
    size_t len = strlen(name);
    for (size_t i = 0; len < sizeof dashed && i <= len; i++)
        dashed[i] = (char)(name[i] == '_' ? '-' : name[i]);
    for (unsigned f = 0; f < IDENTITY_FIELDS; f++)
        if (!strcasecmp(name, identity_names[f]) ||
            (f < IDENTITY_FUNNEL_REQUEST && !strcasecmp(dashed, identity_names[f])))
            return 1;
    return 0;
}
static void packed_field(struct serve_head *h, const char *name, const char *value)
{
    size_t nn = strlen(name) + 1, vn = strlen(value) + 1;
    if (nn + vn > sizeof h->data - h->len) {
        h->error = 1;
        return;
    }
    char *out = h->data + h->len;
    memcpy(out, name, nn);
    ascii_lower_in_place(out);
    memcpy(out + nn, value, vn);
    h->len += nn + vn;
}
void serve_head_field(struct serve_head *h, const char *name, const char *value)
{
    if (strchr(value, '\r') || strchr(value, '\n')) {
        h->error = 1;
        return;
    }
    if (h->error)
        return;
    if (h->packed) {
        packed_field(h, name, value);
        return;
    }
    if (h->len < sizeof h->data)
        h->len += fmt(h->data + h->len, sizeof h->data - h->len, "%s: %s\r\n", name, value);
    if (h->len >= sizeof h->data)
        h->error = 1;
}
static void identity(struct serve_head *h, enum identity_field f, const char *value)
{
    serve_head_field(h, identity_names[f], value);
}
static void encoded(struct serve_head *h, enum identity_field f, const char *value)
{
    size_t n = strlen(value);
    int encode = 0;
    for (size_t i = 0; i < n;) {
        uint32_t cp;
        unsigned used = utf8_decode((const uint8_t *)value + i, n - i, &cp);
        if (!utf8_valid(used, cp)) {
            identity(h, f, "");
            return;
        }
        encode |= cp < 32 && cp != '\t';
        encode |= cp >= 127;
        i += used;
    }
    if (!encode) {
        identity(h, f, value);
        return;
    }
    char out[4096];
    size_t len = 0, word = 0;
    for (size_t i = 0; i < n;) {
        unsigned c = (unsigned char)value[i];
        uint32_t cp;
        unsigned rune = utf8_decode((const uint8_t *)value + i, n - i, &cp);
        unsigned count =
            c == ' ' || (c >= 33 && c <= 126 && c != '=' && c != '?' && c != '_') ? 1 : 3 * rune;
        if (!word || word + count > 63) {
            len += fmt(out + len, sizeof out - len, "%s=?utf-8?q?", word ? "?= " : "");
            word = 0;
        }
        if (len + count + 3 >= sizeof out) {
            h->error = 1;
            return;
        }
        if (c == ' ')
            out[len++] = '_';
        else if (count == 1)
            out[len++] = (char)c;
        else {
            for (unsigned j = 0; j < rune; j++) {
                c = (unsigned char)value[i + j];
                out[len++] = '=';
                out[len++] = hex_upper[c >> 4];
                out[len++] = hex_upper[c & 15];
            }
        }
        word += count;
        i += rune;
    }
    out[len++] = '?';
    out[len++] = '=';
    out[len] = 0;
    identity(h, f, out);
}
static void capabilities(struct serve_head *h, const struct netmap *map, const struct nm_node *node,
                         struct serve_view accept)
{
    if (!accept.json)
        return;
    char all[SERVE_HEAD_MAX], filtered[SERVE_HEAD_MAX];
    struct json_w w;
    json_w_init(&w, all, sizeof all);
    netmap_grants_json(&w, map, node, NULL);
    if (w.overflow) {
        h->error = 1;
        return;
    }
    struct serve_view grants = {all, w.len};
    if (!grants.len || *all != '{')
        return;
    json_w_init(&w, filtered, sizeof filtered);
    json_obj(&w);
    size_t cursor = 0;
    char key[SERVE_KEY_MAX];
    struct serve_view v;
    while ((v = serve_config_next(grants, &cursor, key)).json) {
        size_t at = 0, len;
        struct serve_view wanted;
        char name[SERVE_STRING_MAX + 1];
        while ((wanted = serve_config_next(accept, &at, NULL)).json)
            if (!serve_config_string(wanted, name, &len) && !strcmp(name, key)) {
                json_key(&w, key);
                json_raw(&w, v.json, v.len);
                break;
            }
    }
    json_obj_end(&w);
    if (w.overflow || w.len >= sizeof filtered)
        h->error = 1;
    else {
        filtered[w.len] = 0;
        encoded(h, IDENTITY_APP_CAPABILITIES, filtered);
    }
}
void serve_proxy_identity(struct serve_head *h, const struct netmap *map,
                          const struct serve_http_conn *c, struct serve_view caps)
{
    if (c->funnel) {
        identity(h, IDENTITY_FUNNEL_REQUEST, "?1");
        return;
    }
    const struct nm_node *node = netmap_source_node(map, &c->peer);
    if (!node)
        return;
    if (!node->tags.first.off) {
        const struct nm_user *user = netmap_user(map, node->user);
        if (user) {
            encoded(h, IDENTITY_USER_LOGIN, netmap_string(map, user->login));
            encoded(h, IDENTITY_USER_NAME, netmap_string(map, user->display));
            identity(h, IDENTITY_PROFILE_PIC, netmap_string(map, user->picture));
            identity(h, IDENTITY_HEADERS_INFO, "https://tailscale.com/s/serve-headers");
        }
    }
    capabilities(h, map, node, caps);
}
