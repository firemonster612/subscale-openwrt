/* Serialize the configured and advertised services for Hostinfo and GET /vip-services.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/hex.h"
#include "crypto/crypto.h"
#include "ipn/ipn.h"
#include "ipn/ipn_serve.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_write.h"
#include "serveconfig/serve_config.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum {
    VIP_ROW_OVERHEAD = sizeof "{\"Name\":,\"Ports\":null,\"Active\":false}," - 1,
    VIP_PORT_BYTES = sizeof "\"tcp:65535\"," - 1,
    /* Config names are already escaped in the canonical JSON. A port range costs
     * less than the two or more separate ports it replaces. */
    VIP_CONFIG_BYTES =
        SERVE_JSON_MAX + SERVE_SERVICES_MAX * (VIP_ROW_OVERHEAD + SERVE_TCP_MAX * VIP_PORT_BYTES),
    /* Each nonempty name costs at least four pref bytes with its separator.
     * Allow one empty name and up to six output bytes per input byte for escapes. */
    VIP_PREFS_BYTES =
        6 * IPN_ADVERTISE_SERVICES_JSON + (IPN_ADVERTISE_SERVICES_JSON / 4 + 1) * VIP_ROW_OVERHEAD,
    VIP_SERVICES_BYTES = sizeof "[]\n" - 1 + VIP_CONFIG_BYTES + VIP_PREFS_BYTES
};
static char vip_services_body[VIP_SERVICES_BYTES];

static int earlier(const char *name, const char *after, const char *best)
{
    return (!after || strcmp(name, after) > 0) && (!best || strcmp(name, best) <= 0);
}

static struct serve_view next_service(char name[SERVE_KEY_MAX], const char *after,
                                      struct serve_view services, const struct ipn_prefs *prefs,
                                      int *active)
{
    name[0] = 0;
    *active = 0;
    size_t i = 0;
    char key[SERVE_KEY_MAX];
    struct serve_view at, best = {0};
    while ((at = serve_config_next(services, &i, key)).json)
        if (earlier(key, after, best.json ? name : NULL)) {
            fmt_copy(name, SERVE_KEY_MAX, key);
            best = at;
        }
    i = 0;
    while (prefs &&
           ipn_prefs_next_string(prefs, IPF_ADVERTISE_SERVICES, &i, key, sizeof key) >= 0) {
        if (earlier(key, after, best.json || *active ? name : NULL)) {
            if (strcmp(key, name) != 0) {
                fmt_copy(name, SERVE_KEY_MAX, key);
                best = (struct serve_view){0};
            }
            *active = 1;
        }
    }
    return best;
}

static void write_ports(struct json_w *w, struct serve_view config)
{
    if (serve_config_true(serve_config_member(config, SERVE_FIELD_TUN))) {
        json_arr(w);
        json_str(w, "*", 1);
        json_arr_end(w);
        return;
    }
    uint16_t ports[SERVE_TCP_MAX];
    size_t n = serve_config_ports(config, ports);
    if (!n) {
        json_null(w);
        return;
    }
    json_arr(w);
    for (size_t i = 0; i < n; i++) {
        unsigned first = ports[i];
        while (i + 1 < n && ports[i + 1] == ports[i] + 1)
            i++;
        char port[sizeof "tcp:65535-65535"];
        size_t len = first == ports[i] ? fmt(port, sizeof port, "tcp:%u", first)
                                       : fmt(port, sizeof port, "tcp:%u-%u", first, ports[i]);
        json_str(w, port, len);
    }
    json_arr_end(w);
}

static size_t vip_services(const struct ipn_prefs *prefs)
{
    struct json_w w;
    json_w_init(&w, vip_services_body, sizeof vip_services_body - 1);
    struct serve_view services = serve_config_member(ipn_serve_config(), SERVE_FIELD_SERVICES);
    char name[SERVE_KEY_MAX], previous[SERVE_KEY_MAX];
    const char *after = NULL;
    int active;
    for (;;) {
        struct serve_view config = next_service(name, after, services, prefs, &active);
        if (!config.json && !active)
            break;
        if (!after)
            json_arr(&w);
        json_obj(&w);
        json_key_str(&w, "Name", name);
        json_key(&w, "Ports");
        write_ports(&w, config);
        json_key_bool(&w, "Active", active);
        json_obj_end(&w);
        fmt_copy(previous, sizeof previous, name);
        after = previous;
    }
    if (!after)
        return 0;
    json_arr_end(&w);
    return w.len;
}

static void vip_hash(size_t len, char out[65])
{
    out[0] = 0;
    if (len) {
        uint8_t sum[32];
        vip_services_body[len] = '\n'; /* json.Encoder includes its final newline. */
        crypto_sha256(sum, vip_services_body, len + 1);
        hex_encode(out, sum, sizeof sum);
    }
}

void ipn_serve_vip_hash(const struct ipn_prefs *prefs, char out[65])
{
    vip_hash(vip_services(prefs), out);
}

void ipn_serve_vip_response(struct json_w *w)
{
    char hash[65];
    size_t len = vip_services(ipn_current_prefs());
    vip_hash(len, hash);
    json_obj(w);
    if (len) {
        json_key(w, "VIPServices");
        json_raw(w, vip_services_body, len);
    }
    json_key_str(w, "ServicesHash", hash);
    json_obj_end(w);
}
