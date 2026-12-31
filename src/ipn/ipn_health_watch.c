/* The Warnable registry's serializers and IPN bus publication.
 * Ported from Tailscale v1.104.7 health/state.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "ipn/ipn_health_watch.h"
#include "base/hex.h"
#include "base/lit.h"
#include "base/url.h"
#include "crypto/crypto.h"
#include "health/health.h"
#include "health/health_ids.h"
#include "health/health_tls.h"
#include "ipn/ipn.h"
#include "netmap/netmap.h"
#include "netmap/netmap_json.h"
#include "prefs/ipn_prefs.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static void write_code(struct json_w *w, unsigned id)
{
    json_str(w, health_warnables[id].code, strlen(health_warnables[id].code));
}

static void write_args(struct json_w *w, unsigned id, const struct health_warnable *warning)
{
    const char *keys[HEALTH_ARG_MAX] = {warning->arg_name};
    unsigned count = warning->arg_count ? warning->arg_count : 1;
    for (unsigned i = 1; i < count; i++)
        keys[i] = keys[i - 1] + strlen(keys[i - 1]) + 1;
    json_key(w, "Args");
    json_obj(w);
    for (unsigned left = count; left; left--) {
        unsigned first = count;
        for (unsigned i = 0; i < count; i++)
            if (keys[i] && (first == count || strcmp(keys[i], keys[first]) < 0))
                first = i;
        json_key_str(w, keys[first], health_arg_at(id, first));
        keys[first] = NULL;
    }
    json_obj_end(w);
}
static void builtin_fields(struct json_w *w, const void *data)
{
    unsigned id = *(const unsigned *)data;
    const struct health_warnable *warning = &health_warnables[id];
    char text[HEALTH_TEXT_MAX];
    (void)health_text(id, text);
    static const char *const severities[] = {"low", "medium", "high"};
    json_key_str(w, "Severity", severities[warning->severity]);
    json_key_str(w, "Title", warning->title);
    json_key_str(w, "Text", text);
    netmap_json_time(w, "BrokenSince", health_since(id));
    if (warning->arg_name)
        write_args(w, id, warning);
    /* state.go: every Warnable but warming-up depends on it, for the GUIs. */
    if (id != HEALTH_WARMING) {
        json_key(w, "DependsOn");
        json_arr(w);
        for (unsigned dep = 0; dep < HEALTH_COUNT; dep++)
            if ((!warning->last_dependency || dep != warning->last_dependency) &&
                warning->depends_on >> dep & 1)
                write_code(w, dep);
        if (warning->last_dependency)
            write_code(w, warning->last_dependency);
        write_code(w, HEALTH_WARMING);
        json_arr_end(w);
    }
    if (warning->impacts_connectivity)
        json_key_bool(w, "ImpactsConnectivity", 1);
}

enum {
    DISPLAY_NO_ACTIONS,
    DISPLAY_ACTIONS,
    DISPLAY_HASH
};

struct display_warning {
    struct json_span message;
    int actions;
};

static struct nm_str display_messages(const struct netmap *m)
{
    const struct nm_state *state = m ? netmap_state(m) : NULL;
    if (!state)
        return (struct nm_str){0};
    return state->display_messages.len ? state->display_messages : state->legacy_health;
}

/* The netmap already re-encoded its strings using Go's JSON escaping. */
static struct json_span display_string_value(struct json_span obj, const char *key)
{
    size_t len;
    const char *value = json_value_member(obj.value, obj.len, key, &len);
    return value && *value == '"' ? (struct json_span){value, len} : (struct json_span){"\"\"", 2};
}

static void display_string(struct json_w *w, struct json_span obj, const char *key)
{
    struct json_span field = display_string_value(obj, key);
    json_key(w, key);
    json_raw(w, field.value, field.len);
}

static int valid_action_url(struct json_span action)
{
    char url[JSON_KEY_MAX];
    size_t len, url_len;
    const char *value = json_value_member(action.value, action.len, "URL", &len);
    struct url_http parts;
    if (!value || json_value_string_n(value, len, url, sizeof url, &url_len) ||
        strlen(url) != url_len || strpbrk(url, "\\\r\n\t") || url_http_split(&parts, url))
        return 0;
    const char *control = ipn_current_prefs()->control_url;
    if (!parts.https)
        return !strncmp(control, LIT("http://"));
    if (*control && strcmp(control, TS_DEFAULT_CONTROL_URL) != 0 &&
        strcmp(control, "https://login.tailscale.com") != 0)
        return 1;
    const char *host = parts.host;
    size_t n = parts.host_len;
    return IS_LIT(host, n, "tailscale.com") ||
        (n >= sizeof ".tailscale.com" - 1 &&
         !memcmp(host + n - (sizeof ".tailscale.com" - 1), LIT(".tailscale.com")));
}

static struct json_span display_action(struct json_span msg)
{
    struct json_span action;
    action.value = json_value_member(msg.value, msg.len, "PrimaryAction", &action.len);
    return action.value && valid_action_url(action) ? action : (struct json_span){0};
}

static struct json_span display_part(struct json_span obj, const char *key)
{
    struct json_span field = display_string_value(obj, key);
    return (struct json_span){field.value + 1, field.len - 2};
}

static void action_parts(struct json_span action, struct json_span out[4])
{
    out[0] = (struct json_span){LIT(" ")};
    out[1] = display_part(action, "Label");
    out[2] = (struct json_span){LIT(": ")};
    out[3] = display_part(action, "URL");
}

static void display_fields(struct json_w *w, const void *data)
{
    const struct display_warning *display = data;
    struct json_span msg = display->message, action = display_action(msg);
    size_t n;
    if (display->actions == DISPLAY_HASH) {
        display_string(w, msg, "Severity");
    } else {
        const char *severity = json_value_member(msg.value, msg.len, "Severity", &n);
        const char *level = "medium";
        if (severity && IS_LIT(severity, n, "\"high\""))
            level = "high";
        else if (severity && IS_LIT(severity, n, "\"low\""))
            level = "low";
        json_key_str(w, "Severity", level);
    }
    display_string(w, msg, "Title");
    if (display->actions || !action.value) {
        display_string(w, msg, "Text");
    } else {
        struct json_span parts[5] = {display_part(msg, "Text")};
        action_parts(action, parts + 1);
        json_key(w, "Text");
        json_str_join(w, parts, sizeof parts / sizeof *parts);
    }
    const char *impact = json_value_member(msg.value, msg.len, "ImpactsConnectivity", &n);
    if (impact && IS_LIT(impact, n, "true"))
        json_key_bool(w, "ImpactsConnectivity", 1);
    if (action.value && display->actions) {
        json_key(w, "PrimaryAction");
        json_obj(w);
        display_string(w, action, "URL");
        display_string(w, action, "Label");
        json_obj_end(w);
    }
}

enum {
    DISPLAY_PARTS = 7,
    /* The smallest object holds {"":{}}. Each additional entry needs six bytes. */
    DISPLAY_MESSAGE_MAX = (NETMAP_METADATA_MAX - 1) / (sizeof ",\"\":{}" - 1)
};
_Static_assert(NETMAP_METADATA_MAX <= UINT16_MAX + 1, "display message offsets fit uint16_t");
static uint16_t display_offsets[DISPLAY_MESSAGE_MAX];

static void status_parts(struct json_span msg, struct json_span parts[DISPLAY_PARTS])
{
    parts[0] = display_part(msg, "Title");
    parts[2] = display_part(msg, "Text");
    if (parts[0].len)
        parts[1] = parts[2].len ? (struct json_span){LIT(": ")} : (struct json_span){LIT(".")};
    struct json_span action = display_action(msg);
    if (action.value)
        action_parts(action, parts + 3);
}

struct display_reader {
    struct json_span parts[DISPLAY_PARTS];
    size_t part, at, used, len;
    char escaped[5];
};

/* Sort by the decoded UTF-8 bytes. The netmap's Go-compatible encoding only
 * escapes single BMP runes, which fit in one six-byte escape. */
static int display_byte(struct display_reader *r)
{
    if (r->used < r->len)
        return (unsigned char)r->escaped[r->used++];
    while (r->part < DISPLAY_PARTS && r->at == r->parts[r->part].len) {
        r->part++;
        r->at = 0;
    }
    if (r->part == DISPLAY_PARTS)
        return -1;
    const char *s = r->parts[r->part].value + r->at++;
    if (*s != '\\')
        return (unsigned char)*s;
    size_t n = s[1] == 'u' ? 6 : 2;
    char quoted[8] = {'"'};
    memcpy(quoted + 1, s, n);
    quoted[n + 1] = '"';
    r->at += n - 1;
    if (json_value_string_n(quoted, n + 2, r->escaped, sizeof r->escaped, &r->len))
        return -1;
    r->used = 1;
    return (unsigned char)r->escaped[0];
}

static struct json_span display_at(struct json_span messages, uint16_t offset)
{
    return (struct json_span){messages.value + offset,
                              json_value_end(messages.value, messages.len, offset) - offset};
}

static int status_before(struct json_span messages, uint16_t a, uint16_t b)
{
    struct display_reader left = {0}, right = {0};
    status_parts(display_at(messages, a), left.parts);
    status_parts(display_at(messages, b), right.parts);
    int x, y;
    do {
        x = display_byte(&left);
        y = display_byte(&right);
    } while (x == y && x >= 0);
    return x < y;
}

static void status_sort(struct json_span messages, size_t count)
{
    size_t gap = 1;
    while (gap < count / 3)
        gap = 3 * gap + 1;
    for (; gap; gap /= 3)
        for (size_t i = gap; i < count; i++) {
            uint16_t offset = display_offsets[i];
            size_t j = i;
            while (j >= gap && status_before(messages, offset, display_offsets[j - gap])) {
                display_offsets[j] = display_offsets[j - gap];
                j -= gap;
            }
            display_offsets[j] = offset;
        }
}

static struct json_span status_messages(const struct netmap *m)
{
    struct nm_str stored = display_messages(m);
    return (struct json_span){stored.len ? netmap_string(m, stored) : "", stored.len};
}

static size_t status_index(struct json_span messages, uint16_t *offsets)
{
    size_t cursor = 0, len, count = 0;
    const char *value;
    while ((value = json_value_item(messages.value, messages.len, &cursor, &len))) {
        if (offsets)
            offsets[count] = (uint16_t)(value - messages.value);
        count++;
    }
    return count;
}

/* Native warnings come first. The reference sorts just the control warnings by text. */
void ipn_health_status_json(struct json_w *w, const struct netmap *m)
{
    health_tls_refresh();
    uint64_t visible = health_visible();
    char text[HEALTH_TEXT_MAX];
    for (unsigned id = 0; id < HEALTH_COUNT; id++)
        if (visible >> id & 1)
            json_str(w, text, health_text(id, text));
    struct json_span messages = status_messages(m);
    size_t count = status_index(messages, display_offsets);
    status_sort(messages, count);
    for (size_t i = 0; i < count; i++) {
        struct json_span parts[DISPLAY_PARTS] = {0};
        status_parts(display_at(messages, display_offsets[i]), parts);
        json_str_join(w, parts, DISPLAY_PARTS);
    }
}

struct joined_lines {
    char *out;
    size_t cap, used;
};

static void join_line(struct joined_lines *join, const char *s, size_t n)
{
    size_t space = join->cap - 1 - join->used;
    if (n > space)
        n = space;
    memcpy(join->out + join->used, s, n);
    join->used += n;
}

static size_t join_warnings(struct joined_lines *join, uint64_t visible, struct json_span messages)
{
    int first = 1;
    char text[HEALTH_TEXT_MAX];
    for (unsigned id = 0; id < HEALTH_COUNT && join->used < join->cap - 1; id++) {
        if (!(visible >> id & 1))
            continue;
        if (!first)
            join_line(join, "\n", 1);
        first = 0;
        join_line(join, text, health_text(id, text));
    }
    size_t count = status_index(messages, display_offsets);
    status_sort(messages, count);
    for (size_t i = 0; i < count && join->used < join->cap - 1; i++) {
        struct display_reader reader = {0};
        status_parts(display_at(messages, display_offsets[i]), reader.parts);
        if (!first)
            join_line(join, "\n", 1);
        first = 0;
        while (join->used < join->cap - 1) {
            int byte = display_byte(&reader);
            if (byte < 0)
                break;
            join->out[join->used++] = (char)byte;
        }
    }
    join->out[join->used] = 0;
    return count;
}

size_t ipn_health_lines(char *out, size_t cap)
{
    health_tls_refresh();
    uint64_t visible = health_visible();
    struct json_span messages = status_messages(ipn_netmap());
    size_t builtins = (size_t)__builtin_popcountll(visible);
    if (!cap)
        return builtins + status_index(messages, NULL);
    struct joined_lines join = {.out = out, .cap = cap};
    return builtins + join_warnings(&join, visible, messages);
}

static void hash_bytes(void *ctx, const char *s, size_t n)
{
    crypto_sha256_update(ctx, s, n);
}

/* The warning with its ETag: the SHA-256 of its other fields' JSON and a newline. */
static void write_warning(struct json_w *w, const char *code,
                          void (*fields)(struct json_w *, const void *), const void *data,
                          const void *rendered)
{
    crypto_sha256_ctx hash;
    crypto_sha256_init(&hash);
    struct json_window window = {.write = hash_bytes, .ctx = &hash};
    struct json_w input;
    json_w_window(&input, &window);
    json_obj(&input);
    json_key_str(&input, "WarnableCode", code);
    fields(&input, data);
    json_obj_end(&input);
    json_window_end(&window, JSON_WINDOW_NEWLINE);
    uint8_t digest[32];
    char etag[2 * sizeof digest + 1];
    crypto_sha256_final(&hash, digest);
    hex_encode(etag, digest, sizeof digest);
    json_key(w, code);
    json_obj(w);
    json_key_str(w, "WarnableCode", code);
    fields(w, rendered);
    json_key_str(w, "ETag", etag);
    json_obj_end(w);
}

/* The shown ids, by code as Go's encoding/json sorts map keys. */
static size_t sorted_ids(uint8_t ids[HEALTH_COUNT])
{
    uint64_t visible = health_visible();
    size_t n = 0;
    for (unsigned id = 0; id < HEALTH_COUNT; id++) {
        if (!(visible >> id & 1))
            continue;
        size_t at = n++;
        while (at && strcmp(health_warnables[ids[at - 1]].code, health_warnables[id].code) > 0) {
            ids[at] = ids[at - 1];
            at--;
        }
        ids[at] = (uint8_t)id;
    }
    return n;
}

#define CONTROL_HEALTH_PREFIX "control-health."

static void write_display_messages(struct json_w *w, const struct netmap *m, struct nm_str messages,
                                   int actions)
{
    char code[sizeof CONTROL_HEALTH_PREFIX - 1 + JSON_KEY_MAX] = CONTROL_HEALTH_PREFIX;
    char *id = code + sizeof CONTROL_HEALTH_PREFIX - 1;
    const char *obj = netmap_string(m, messages), *after = NULL;
    struct display_warning display = {.actions = DISPLAY_ACTIONS};
    struct json_span *msg = &display.message;
    while (
        (msg->value = json_value_next_key(obj, messages.len, after, id, JSON_KEY_MAX, &msg->len))) {
        struct display_warning rendered = {*msg, actions};
        if (actions == DISPLAY_HASH) {
            json_key(w, id);
            json_obj(w);
            display_fields(w, &rendered);
            json_obj_end(w);
        } else {
            write_warning(w, code, display_fields, &display, &rendered);
        }
        after = id;
    }
}

void ipn_health_control_changed(const struct netmap *m)
{
    static uint8_t last[32];
    uint8_t next[sizeof last] = {0};
    struct nm_str messages = display_messages(m);
    if (messages.len) {
        crypto_sha256_ctx hash;
        crypto_sha256_init(&hash);
        struct json_window window = {.write = hash_bytes, .ctx = &hash};
        struct json_w w;
        json_w_window(&w, &window);
        json_obj(&w);
        write_display_messages(&w, m, messages, DISPLAY_HASH);
        json_obj_end(&w);
        crypto_sha256_final(&hash, next);
    }
    if (memcmp(last, next, sizeof last) != 0) {
        memcpy(last, next, sizeof last);
        health_control_changed();
    }
}

void ipn_health_snapshot_json(struct json_w *w, const struct netmap *m, int actions)
{
    uint8_t ids[HEALTH_COUNT];
    size_t n = sorted_ids(ids);
    struct nm_str messages = display_messages(m);
    json_obj(w);
    json_key(w, "Warnings");
    if (!n && !messages.len) {
        json_null(w);
    } else {
        json_obj(w);
        for (size_t i = 0; i < n; i++) {
            unsigned id = ids[i];
            const char *code = health_warnables[id].code;
            if (messages.len && strcmp(code, CONTROL_HEALTH_PREFIX) > 0) {
                write_display_messages(w, m, messages, actions);
                messages.len = 0;
            }
            write_warning(w, code, builtin_fields, &id, &id);
        }
        if (messages.len)
            write_display_messages(w, m, messages, actions);
        json_obj_end(w);
    }
    json_obj_end(w);
}
