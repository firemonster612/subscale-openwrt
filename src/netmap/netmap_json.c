/* tailcfg scalar/list and UserProfile output.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "netmap/netmap_json.h"
#include "base/fmt.h"
#include "base/gotime.h"
#include "base/netaddr.h"
#include "netmap/netmap.h"
#include "netmap/netmap_internal.h"
#include "netmap/netmap_json_internal.h"
#include "netmap/netmap_metadata.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>

void netmap_json_time(struct json_w *w, const char *key, const struct gotime *time)
{
    char text[48];
    size_t n = gotime_format(text, sizeof text, time);
    json_key(w, key);
    json_str(w, text, n);
}
void netmap_json_metadata(struct json_w *w, const struct netmap *m, const struct nm_node *node,
                          enum nm_meta k)
{
    size_t n;
    const char *v = netmap_metadata(m, node, k, &n);
    if (v) {
        json_key(w, netmap_metadata_keys[k]);
        json_raw(w, v, n);
    }
}
void netmap_json_texts(struct json_w *w, const struct netmap *m, struct nm_text_list list)
{
    if (!list.first.off && !list.nonnil) {
        json_null(w);
        return;
    }
    json_arr(w);
    for (const struct nm_text *t = netmap_first(m, list); t; t = netmap_next(m, t)) {
        const char *s = netmap_string(m, t->value);
        json_str(w, s, strlen(s));
    }
    json_arr_end(w);
}
void netmap_json_prefixes(struct json_w *w, const struct netmap *m, struct nm_prefix_list list,
                          enum netmap_prefix_form form)
{
    if (!list.first.off && !list.nonnil) {
        json_null(w);
        return;
    }
    json_arr(w);
    for (const struct nm_prefix *p = netmap_first(m, list); p; p = netmap_next(m, p)) {
        struct netaddr a = {p->prefix.family, {0}, 0};
        char text[64];
        memcpy(a.ip, p->prefix.ip, sizeof a.ip);
        netaddr_format(&a, text, sizeof text);
        if (form == NETMAP_PREFIX_BITS)
            fmt(text + strlen(text), sizeof text - strlen(text), "/%u", p->prefix.bits);
        json_str(w, text, strlen(text));
    }
    json_arr_end(w);
}
int netmap_json_user_cmp(int64_t a, int64_t b)
{
    char x[24], y[24];
    fmt(x, sizeof x, "%lld", (long long)a);
    fmt(y, sizeof y, "%lld", (long long)b);
    return strcmp(x, y);
}
void netmap_json_user(struct json_w *w, const struct netmap *m, const struct nm_user *user)
{
    json_obj(w);
    json_key_i64(w, "ID", user ? user->id : 0);
    json_key_str(w, "LoginName", user ? netmap_string(m, user->login) : "");
    json_key_str(w, "DisplayName", user ? netmap_string(m, user->display) : "");
    if (user && user->picture.len)
        json_key_str(w, "ProfilePicURL", netmap_string(m, user->picture));
    if (user && user->groups.first.off) {
        json_key(w, "Groups");
        netmap_json_texts(w, m, user->groups);
    }
    json_obj_end(w);
}
void netmap_json_caps_deprecated(struct json_w *w, const struct netmap *m, const struct nm_node *n)
{
    if (!n || n->capmap.len <= 2)
        return;
    static const char deprecated[] =
        "HTTPS://TAILSCALE.COM/s/DEPRECATED-NODE-CAPS#see-https://github.com/tailscale/"
        "tailscale/issues/11508";
    json_key(w, "Capabilities");
    json_arr(w);
    json_str(w, deprecated, sizeof deprecated - 1);
    char name[JSON_KEY_MAX] = "";
    size_t len;
    while (json_value_next_key(netmap_string(m, n->capmap), n->capmap.len, name, name, sizeof name,
                               &len))
        json_str(w, name, strlen(name));
    json_arr_end(w);
}
