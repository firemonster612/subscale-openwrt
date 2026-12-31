/* Shared codecs for the OAuth token API and the tailnet auth-key API. */
/* Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "cli/cli_login_keys.h"
#include "base/base64.h"
#include "base/flag.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/lit.h"
#include "base/url.h"
#include "cli/cli.h"
#include "cli/cli_https.h"
#include "cli/cli_scratch.h"
#include "crypto/crypto.h"
#include "prefs/ipn_prefs.h"
#include "proto/http1.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include "tka/tka_authkey.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

_Static_assert(2 * CLI_DIAGNOSTIC_MAX <= (int)CLI_SCRATCH_MAX, "login diagnostics fit CLI scratch");

static int decode_attribute(char *out, const char *start, size_t n)
{
    if (n >= CLI_LOGIN_BASE_MAX)
        return cli_fail("attribute too long");
    char escaped[CLI_LOGIN_BASE_MAX];
    for (size_t i = 0; i < n; i++) {
        if (start[i] == '%' &&
            (i + 2 >= n || hex_digit(start[i + 1]) < 0 || hex_digit(start[i + 2]) < 0)) {
            char quote[16];
            size_t bad = n - i < 3 ? n - i : 3;
            fmt(escaped, sizeof escaped, "%.*s", (int)bad, start + i);
            flag_quote(quote, sizeof quote, escaped);
            return cli_fail("invalid URL escape %s", quote);
        }
        escaped[i] = start[i];
        if (escaped[i] == '+')
            escaped[i] = ' ';
    }
    escaped[n] = 0;
    return url_unescape(out, CLI_LOGIN_BASE_MAX, escaped) ? cli_fail("invalid URL attribute") : 0;
}

static int find_attribute(const char *name, enum cli_login_flow flow)
{
    if (!strcmp(name, "ephemeral"))
        return 0;
    if (!strcmp(name, "preauthorized"))
        return 1;
    if (flow == CLI_LOGIN_OAUTH && !strcmp(name, "baseURL"))
        return 2;
    return -1;
}

static int set_attribute(struct cli_login_attributes *a, const char *name, const char *value,
                         unsigned field, enum cli_login_flow flow)
{
    if (field == 2) {
        if (*value)
            fmt_copy(a->base, sizeof a->base, value);
        return 0;
    }
    char quote[CLI_ERROR_MAX];
    int *out = field == 0 ? &a->ephemeral : &a->preauthorized;
    if ((!*value && flow == CLI_LOGIN_OAUTH) || !flag_parse_bool(value, out))
        return 0;
    flag_quote(quote, sizeof quote, value);
    if (flow == CLI_LOGIN_WIF)
        return cli_fail("strconv.ParseBool: parsing %s: invalid syntax", quote);
    return cli_fail("invalid attribute boolean attribute %s value %s", name, quote);
}

int cli_login_attributes(struct cli_login_attributes *attrs, const char *query,
                         enum cli_login_flow flow)
{
    attrs->ephemeral = flow == CLI_LOGIN_OAUTH || !query;
    attrs->preauthorized = 0;
    if (!query)
        return 0;
    unsigned seen = 0;
    while (*query) {
        size_t n = strcspn(query, "&");
        const char *eq = memchr(query, '=', n);
        size_t key_len = eq ? (size_t)(eq - query) : n;
        char key[CLI_LOGIN_BASE_MAX] = "", value[CLI_LOGIN_BASE_MAX] = "";
        if (memchr(query, ';', n))
            return cli_fail("invalid semicolon separator in query");
        if (decode_attribute(key, query, key_len) ||
            decode_attribute(value, eq ? eq + 1 : query + n, eq ? n - key_len - 1 : 0))
            return 1;
        query += n + (query[n] != 0);
        if (!n)
            continue;
        int field = find_attribute(key, flow);
        if (field < 0) {
            char quoted[CLI_ERROR_MAX];
            flag_quote(quoted, sizeof quoted, key);
            return cli_fail(flow == CLI_LOGIN_OAUTH ? "unknown attribute %s"
                                                    : "unknown optional config attribute %s",
                            quoted);
        }
        unsigned bit = 1u << (unsigned)field;
        if (seen & bit)
            continue;
        if (set_attribute(attrs, key, value, (unsigned)field, flow))
            return 1;
        seen |= bit;
    }
    return 0;
}

int cli_login_has_tags(const struct ipn_prefs *p)
{
    return ipn_prefs_count(p, IPF_ADVERTISE_TAGS) != 0;
}

int cli_login_form_escape(char *out, size_t cap, const char *raw)
{
    if (url_escape(out, cap, raw))
        return cli_fail("OAuth form value too long");
    const char *s = out;
    char *p = out;
    while (*s) {
        if (!strncmp(s, LIT("%20"))) {
            *p++ = '+';
            s += 3;
        } else
            *p++ = *s++;
    }
    *p = 0;
    return 0;
}

int cli_login_basic(char *out, size_t cap, const char *user, const char *pass)
{
    char both[CLI_LOGIN_AUTH_HEADER_MAX];
    size_t n = fmt(both, sizeof both, "%s:%s", user, pass);
    int too_long = n >= sizeof both || ((n + 2) / 3) * 4 + sizeof "Basic " > cap;
    if (!too_long) {
        memcpy(out, LIT("Basic "));
        base64_encode(out + sizeof "Basic " - 1, (const uint8_t *)both, n);
    }
    crypto_wipe(both, sizeof both);
    return too_long ? cli_fail("OAuth Authorization header too long") : 0;
}

int cli_login_json_string(const char *data, size_t len, const char *name, char *out, size_t cap)
{
    size_t n;
    const char *v = json_value_member(data, len, name, &n);
    out[0] = 0;
    return v && !json_value_is_null(v, n) ? json_value_string(v, n, out, cap) : 0;
}

static int is_form(const char *type)
{
    size_t n = strcspn(type, ";");
    return (n == sizeof "application/x-www-form-urlencoded" - 1 &&
            !memcmp(type, LIT("application/x-www-form-urlencoded"))) ||
        (n == sizeof "text/plain" - 1 && !memcmp(type, LIT("text/plain")));
}

static int token_field(const struct cli_remote_response *r, const char *field, char *out,
                       size_t cap)
{
    if (!is_form(r->content_type))
        return cli_login_json_string(r->body, r->len, field, out, cap);
    out[0] = 0;
    return url_form_value(r->body, r->len, field, out, cap) < 0 ? -1 : 0;
}

static const char *json_kind(char first)
{
    switch (first) {
    case '{':
        return "object";
    case '[':
        return "array";
    case '"':
        return "string";
    case 't':
    case 'f':
        return "bool";
    default:
        return "number";
    }
}

static int object_error(const struct cli_remote_response *r, const char *type, char *error,
                        size_t cap)
{
    if (!json_go_error_valid(r->body, r->len, error, cap))
        return 1;
    char first = r->body[strspn(r->body, " \t\r\n")];
    if (first == '{' || first == 'n')
        return 0;
    fmt(error, cap, "json: cannot unmarshal %s into Go value of type %s", json_kind(first), type);
    return 1;
}

static int string_field_error(const struct cli_remote_response *r, const char *name,
                              const char *type)
{
    size_t n;
    const char *v = json_value_member(r->body, r->len, name, &n);
    if (v && *v != '"' && !json_value_is_null(v, n))
        return cli_fail("json: cannot unmarshal %s into Go struct field %s.%s of type string",
                        json_kind(*v), type, name);
    return 0;
}

static int token_error(const struct cli_remote_response *r, int has_code)
{
    if (!has_code)
        return cli_fail("oauth2: cannot fetch token: %u %s\nResponse: %s", r->status,
                        http1_reason(r->status), r->body);
    char *error = cli_scratch_take(), *value = error + CLI_DIAGNOSTIC_MAX;
    size_t len = fmt_copy(error, CLI_DIAGNOSTIC_MAX, "oauth2:");
    static const char *const fields[] = {"error", "error_description", "error_uri"};
    for (size_t i = 0; i < sizeof fields / sizeof fields[0] && len + 1 < CLI_DIAGNOSTIC_MAX; i++) {
        if (!token_field(r, fields[i], value, CLI_DIAGNOSTIC_MAX) && *value) {
            error[len++] = ' ';
            len += flag_quote(error + len, CLI_DIAGNOSTIC_MAX - len, value);
        }
    }
    int failed = cli_fail("%s", error);
    crypto_wipe(error, 2 * (size_t)CLI_DIAGNOSTIC_MAX);
    cli_scratch_give();
    return failed;
}

static int token_json_error(const struct cli_remote_response *r)
{
    char error[192];
    if (object_error(r, "internal.tokenJSON", error, sizeof error))
        return cli_fail("%s", error);
    static const char *const fields[] = {"access_token", "token_type",        "refresh_token",
                                         "error",        "error_description", "error_uri"};
    for (size_t i = 0; i < sizeof fields / sizeof fields[0]; i++)
        if (string_field_error(r, fields[i], "tokenJSON"))
            return 1;
    return 0;
}

int cli_login_token_post(enum cli_login_flow flow, const char *url, const char *form,
                         const char *auth, struct cli_login_token *token,
                         struct cli_remote_response *r)
{
    const struct http1_header headers[] = {{"Content-Type", "application/x-www-form-urlencoded"},
                                           {"Connection", "close"},
                                           {"User-Agent", "Go-http-client/1.1"},
                                           {"Authorization", auth}};
    const struct cli_remote_request q = {.method = "POST",
                                         .url = url,
                                         .description = "OAuth token",
                                         .headers = headers,
                                         .count = auth ? 4 : 3,
                                         .body = form,
                                         .length = strlen(form),
                                         .timeout_ms = 10000,
                                         .total_timeout_ms = flow == CLI_LOGIN_WIF ? 10000 : 0};
    *r = (struct cli_remote_response){0};
    if (cli_remote_request(&q, r))
        return 1;
    int bad_status = r->status / 100 != 2;
    if (!is_form(r->content_type) && token_json_error(r))
        return bad_status ? token_error(r, 0)
                          : cli_fail("oauth2: cannot parse json: %s", cli_error_text());
    char code[2] = "";
    int has_code = token_field(r, "error", code, sizeof code) || *code;
    if (bad_status || has_code)
        return token_error(r, has_code);
    if (token_field(r, "access_token", token->access, sizeof token->access) ||
        token_field(r, "token_type", token->type, sizeof token->type))
        return cli_fail("oauth2: cannot parse token response");
    return *token->access ? 0 : cli_fail("oauth2: server response missing access_token");
}

static void key_request(struct json_w *w, const struct cli_login_attributes *attrs,
                        const struct ipn_prefs *p)
{
    json_obj(w);
    json_key(w, "capabilities");
    json_obj(w);
    json_key(w, "devices");
    json_obj(w);
    json_key(w, "create");
    json_obj(w);
    json_key_bool(w, "reusable", 0);
    json_key_bool(w, "ephemeral", attrs->ephemeral);
    json_key_bool(w, "preauthorized", attrs->preauthorized);
    json_key(w, "tags");
    json_arr(w);
    char tag[IPN_TAGS_JSON];
    size_t cursor = 0;
    int n;
    while ((n = ipn_prefs_next_string(p, IPF_ADVERTISE_TAGS, &cursor, tag, sizeof tag)) >= 0)
        json_str(w, tag, (size_t)n);
    json_arr_end(w);
    json_obj_end(w);
    json_obj_end(w);
    json_obj_end(w);
    json_obj_end(w);
}

static int key_error(const struct cli_remote_response *r)
{
    char error[192];
    int malformed = object_error(r, "tailscale.ErrResponse", error, sizeof error);
    if (!malformed &&
        (string_field_error(r, "message", "ErrResponse") ||
         string_field_error(r, "Message", "ErrResponse"))) {
        fmt_copy(error, sizeof error, cli_error_text());
        malformed = 1;
    }
    char *text = cli_scratch_take(), *message = text + CLI_DIAGNOSTIC_MAX;
    int failed;
    if (malformed) {
        flag_quote_bytes(text, CLI_DIAGNOSTIC_MAX, r->body, r->len);
        failed = cli_fail("json.Unmarshal %s: %s", text, error);
    } else {
        cli_login_json_string(r->body, r->len, "message", message, CLI_DIAGNOSTIC_MAX);
        if (!*message)
            cli_login_json_string(r->body, r->len, "Message", message, CLI_DIAGNOSTIC_MAX);
        flag_quote(text, CLI_DIAGNOSTIC_MAX, message);
        failed = cli_fail("Status: %u, Message: %s", r->status, text);
    }
    crypto_wipe(text, 2 * (size_t)CLI_DIAGNOSTIC_MAX);
    cli_scratch_give();
    return failed;
}

int cli_login_create_key(const struct cli_login_attributes *attrs, const struct ipn_prefs *p,
                         const char *authorization, const char *agent, char *out)
{
    char url[CLI_LOGIN_URL_MAX], body[IPN_TAGS_JSON + 160];
    fmt(url, sizeof url, "%s" CLI_LOGIN_KEYS_PATH, attrs->base);
    struct json_w w;
    json_w_init(&w, body, sizeof body);
    key_request(&w, attrs, p);
    const struct http1_header headers[] = {
        {"Authorization", authorization}, {"User-Agent", agent}, {"Connection", "close"}};
    const struct cli_remote_request q = {.method = "POST",
                                         .url = url,
                                         .description = "auth key",
                                         .headers = headers,
                                         .count = 3,
                                         .body = body,
                                         .length = w.len};
    struct cli_remote_response r;
    if (cli_remote_request(&q, &r))
        return 1;
    char error[192];
    int failed = 0;
    if (r.status != 200)
        failed = key_error(&r);
    else if (object_error(&r, "struct { tailscale.Key; Secret string \"json:\\\"key\\\"\" }", error,
                          sizeof error))
        failed = cli_fail("%s", error);
    else if (cli_login_json_string(r.body, r.len, "key", out, TKA_AUTHKEY_MAX + 1)) {
        crypto_wipe(out, TKA_AUTHKEY_MAX + 1);
        failed = cli_fail("invalid auth key API response");
    }
    cli_remote_response_clear();
    return failed;
}
