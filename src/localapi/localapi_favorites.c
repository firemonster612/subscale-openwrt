/* LocalAPI favorites, a per-profile set of pins changed one category at a time. */
/* Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/lit.h"
#include "ipn/ipn_profile_data.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "localapi/localapi_profile_data.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <string.h>

static int write_pins(struct json_w *w, const char *field, const char *items, size_t n)
{
    if (!items || json_value_is_null(items, n))
        return 0;
    if (*items != '[')
        return -1;
    json_key(w, field);
    json_arr(w);
    size_t cursor = 0, len;
    const char *item, *member = !strcmp(field, "Services") ? "Name" : "ID";
    while ((item = json_value_item(items, n, &cursor, &len))) {
        if (*item != '{' && !json_value_is_null(item, len))
            return -1;
        size_t count = 0;
        const char *value = json_value_member(item, len, member, &count);
        json_obj(w);
        if (localapi_profile_data_string(w, member, value, count))
            return -1;
        json_obj_end(w);
    }
    json_arr_end(w);
    return 0;
}

static int write_pin_set(struct json_w *w, const char *old, size_t old_len, const char *body,
                         size_t len)
{
    size_t pins_len = 0;
    const char *pins = json_value_member(body, len, "Pins", &pins_len);
    if (pins && *pins != '{' && !json_value_is_null(pins, pins_len))
        return -2;
    static const char *const fields[][2] = {
        {"Devices", "DevicesSet"}, {"ExitNodes", "ExitNodesSet"}, {"Services", "ServicesSet"}};
    json_obj(w);
    for (size_t i = 0; i < sizeof fields / sizeof fields[0]; i++) {
        size_t n = 0;
        const char *set = json_value_member(body, len, fields[i][1], &n);
        int replace = set && n == 4 && !memcmp(set, LIT("true"));
        const char *source = replace ? pins : old;
        const char *value = source
            ? json_value_member(source, replace ? pins_len : old_len, fields[i][0], &n)
            : NULL;
        if (write_pins(w, fields[i][0], value, n))
            return -1;
    }
    json_obj_end(w);
    return 0;
}

static void pins_request(struct localapi_req *r, const char *body, size_t body_len)
{
    const char *current;
    size_t len;
    const char *error = ipn_profile_data_read(IPN_PROFILE_DATA_FAVORITES, &current, &len);
    if (error) {
        localapi_reply_error(r, 500, error);
        return;
    }
    struct json_w w;
    localapi_profile_data_json_init(&w);
    if (write_pin_set(&w, current, len, NULL, 0)) {
        localapi_reply_error(r, 500, "invalid saved pinned favorites");
        return;
    }
    if (!body) {
        localapi_profile_data_reply(r, &w);
        return;
    }
    if (!ipn_profile_data_available(IPN_PROFILE_DATA_FAVORITES)) {
        localapi_reply_error(r, 500, "no store available to persist pinned favorites");
        return;
    }
    localapi_profile_data_json_init(&w);
    int rc = write_pin_set(&w, current, len, body, body_len);
    if (rc == -2)
        localapi_reply_error(r, 400, "Pins must be an object");
    else if (rc)
        localapi_reply_error(r, 400, "invalid pinned favorites");
    else
        localapi_profile_data_save(r, IPN_PROFILE_DATA_FAVORITES, &w);
}

void localapi_serve_pins(struct localapi_req *r)
{
    if (!strcmp(localapi_method(r), "POST"))
        localapi_profile_data_receive(r, pins_request);
    else
        pins_request(r, NULL, 0);
}
