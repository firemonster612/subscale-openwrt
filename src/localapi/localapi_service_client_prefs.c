/* LocalAPI desktop service launch preferences, merged by key and stamped on use. */
/* Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/gotime.h"
#include "base/loop.h"
#include "ipn/ipn_profile_data.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "localapi/localapi_profile_data.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

static int write_last_used(struct json_w *w, const char *prior, size_t len, int update)
{
    size_t n = 0;
    const char *value = json_value_member(prior, len, "LastUsed", &n);
    struct gotime used = {0};
    if (value && !json_value_is_null(value, n) &&
        (*value != '"' || gotime_parse(&used, value + 1, n - 2)))
        return -1;
    char stamp[40];
    if (update) {
        struct timespec now = loop_wall_clock();
        fmt_time_local(stamp, sizeof stamp, now.tv_sec, (uint32_t)now.tv_nsec);
    } else if (used.sec || used.nsec) {
        gotime_format(stamp, sizeof stamp, &used);
    } else {
        return 0;
    }
    json_key_str(w, "LastUsed", stamp);
    return 0;
}

static int write_pref(struct json_w *w, const char *body, size_t len, const char *prior,
                      size_t prior_len)
{
    if (prior && *prior != '{' && !json_value_is_null(prior, prior_len))
        return -2;
    static const char *const fields[] = {"Client", "Username", "DatabaseName"};
    json_obj(w);
    for (size_t i = 0; i < sizeof fields / sizeof fields[0]; i++) {
        size_t n = 0, old_n = 0;
        const char *raw = json_value_member(body, len, fields[i], &n);
        const char *old = json_value_member(prior, prior_len, fields[i], &old_n);
        if (old && *old != '"' && !json_value_is_null(old, old_n))
            return -2;
        if (!raw || json_value_is_null(raw, n) || (*raw == '"' && n == 2)) {
            if (localapi_profile_data_string(w, fields[i], old, old_n))
                return -2;
        } else if (localapi_profile_data_string(w, fields[i], raw, n))
            return -1;
    }
    if (write_last_used(w, prior, prior_len, body != NULL))
        return -2;
    json_obj_end(w);
    return 0;
}

/* Map order is the order of the decoded keys, as in encoding/json. */
static int merge_pref(struct json_w *w, const char *old, size_t old_len, const char *body,
                      size_t len, const char *key)
{
    char name[JSON_KEY_MAX];
    size_t n;
    const char *value = json_value_next_key(old, old_len, NULL, name, sizeof name, &n);
    int written = 0;
    json_obj(w);
    while (value) {
        int order = key ? strcmp(key, name) : 1;
        if (!written && order <= 0) {
            json_key(w, key);
            int rc = write_pref(w, body, len, order == 0 ? value : NULL, order == 0 ? n : 0);
            if (rc)
                return rc;
            written = 1;
        }
        if (order != 0) {
            json_key(w, name);
            int rc = write_pref(w, NULL, 0, value, n);
            if (rc)
                return rc;
        }
        value = json_value_next_key(old, old_len, name, name, sizeof name, &n);
    }
    if (key && !written) {
        json_key(w, key);
        if (write_pref(w, body, len, NULL, 0))
            return -1;
    }
    json_obj_end(w);
    return 0;
}

static int request_key(struct localapi_req *r, const char *body, size_t len, char key[JSON_KEY_MAX])
{
    size_t n = 0;
    const char *raw = json_value_member(body, len, "Key", &n);
    if (raw && !json_value_is_null(raw, n) && json_value_string(raw, n, key, JSON_KEY_MAX)) {
        localapi_reply_error(r, 400, "invalid service client pref key");
        return -1;
    }
    if (!*key) {
        localapi_reply_error(r, 400, "service client pref key is required");
        return -1;
    }
    if (!ipn_profile_data_available(IPN_PROFILE_DATA_SERVICES)) {
        localapi_reply_error(r, 500, "no store available to persist service client prefs");
        return -1;
    }
    return 0;
}

static void service_prefs_request(struct localapi_req *r, const char *body, size_t body_len)
{
    char key[JSON_KEY_MAX] = "";
    if (body && request_key(r, body, body_len, key))
        return;
    const char *current;
    size_t len;
    const char *error = ipn_profile_data_read(IPN_PROFILE_DATA_SERVICES, &current, &len);
    if (error) {
        localapi_reply_error(r, 500, error);
        return;
    }
    struct json_w w;
    localapi_profile_data_json_init(&w);
    int rc = merge_pref(&w, current, len, body, body_len, body ? key : NULL);
    if (rc == -2)
        localapi_reply_error(r, 500, "invalid saved service client pref");
    else if (rc)
        localapi_reply_error(r, 400, "invalid service client pref");
    else if (body)
        localapi_profile_data_save(r, IPN_PROFILE_DATA_SERVICES, &w);
    else
        localapi_profile_data_reply(r, &w);
}

void localapi_serve_service_client_prefs(struct localapi_req *r)
{
    if (!strcmp(localapi_method(r), "POST"))
        localapi_profile_data_receive(r, service_prefs_request);
    else
        service_prefs_request(r, NULL, 0);
}
