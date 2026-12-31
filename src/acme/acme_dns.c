/* Set DNS-01 TXT records through the authenticated control Noise connection. */
/* Ported from Tailscale v1.104.7; Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "acme/acme.h"
#include "base/ascii.h"
#include "base/fmt.h"
#include "base/key.h"
#include "control/control.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "netmap/netmap_key.h"
#include "proto/http1.h"
#include "proto/json_write.h"
#include "tailcfg/tailcfg.h"
#include <string.h>

const char *acme_set_dns(const struct netmap *map, const char *name, const char *value,
                         control_rpc_cb *cb, void *ctx)
{
    const struct nm_node *self = map ? netmap_self(map) : NULL;
    if (!self)
        return "no netmap available";
    if (!*name)
        return "missing 'name'";
    if (!*value)
        return "missing 'value'";
    metric_inc(SET_DNS);
    char key[KEY_NODE_TEXT_MAX], body[1024];
    key_node_text(key, netmap_node_key(self));
    struct json_w w;
    json_w_init(&w, body, sizeof body);
    json_obj(&w);
    json_key(&w, "Version");
    json_raw(&w, TS_CAP_VERSION, sizeof TS_CAP_VERSION - 1);
    json_key_str(&w, "NodeKey", key);
    json_key_str(&w, "Name", name);
    json_key_str(&w, "Type", "TXT");
    json_key_str(&w, "Value", value);
    json_obj_end(&w);
    if (w.overflow) {
        metric_inc(SET_DNS_ERROR);
        return "set-dns request exceeds limit";
    }
    const struct control_rpc req = {.method = "POST",
                                    .path = "/machine/set-dns",
                                    .body = body,
                                    .len = w.len,
                                    .style = CONTROL_REQUEST_JSON};
    if (!control_noise_request(&req, cb, ctx))
        return NULL;
    metric_inc(SET_DNS_ERROR);
    return "control request unavailable";
}
static int ascii_space(char c)
{
    return ascii_is_space(c);
}
void acme_set_dns_error(char out[ACME_SET_DNS_ERROR_MAX], unsigned status, const char *body,
                        size_t len)
{
    if (!body)
        body = "", len = 0;
    while (len && ascii_space(*body))
        body++, len--;
    while (len && ascii_space(body[len - 1]))
        len--;
    /* Go's %.200s counts runes: cut before the 201st rune's first byte. */
    size_t cut = 0;
    for (unsigned runes = 0; cut < len; cut++)
        if (((unsigned char)body[cut] & 0xc0) != 0x80 && runes++ == 200)
            break;
    fmt(out, ACME_SET_DNS_ERROR_MAX, "set-dns response: %u %s, %.*s", status, http1_reason(status),
        (int)cut, body);
}
void acme_set_dns_failed(char out[ACME_SET_DNS_FAILED_MAX], const char *name, const char *value,
                         const char *error)
{
    /* Go's %q: DNS names and base64url values need no escapes. */
    fmt(out, ACME_SET_DNS_FAILED_MAX, "SetDNS \"%s\" => \"%s\": %s", name, value, error);
}
