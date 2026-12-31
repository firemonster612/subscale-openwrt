/* Obtain the audience's OIDC token from GitHub Actions or cloud metadata. */
/* Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "cli/cli_identity_provider.h"
#include "base/ascii.h"
#include "base/fmt.h"
#include "base/url.h"
#include "cli/cli_https.h"
#include "cli/cli_login_keys.h"
#include "crypto/crypto.h"
#include "proto/http1.h"
#include "proto/json_value.h"
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

static int github_url(char *out, size_t cap, const char *url, const char *audience)
{
    if (!*audience)
        return fmt_copy(out, cap, url) >= cap;
    const char *end = url + strcspn(url, "#");
    const char *query = memchr(url, '?', (size_t)(end - url));
    const char *base_end = query ? query : end;
    size_t n = fmt(out, cap, "%.*s?audience=%s", (int)(base_end - url), url, audience);
    for (const char *pair = query ? query + 1 : end; pair < end && n < cap;) {
        const char *next = memchr(pair, '&', (size_t)(end - pair));
        next = next ? next : end;
        size_t len = (size_t)(next - pair);
        char value[1];
        /* A matching key returns nonzero even if its value does not fit. */
        if (len && !url_form_value(pair, len, "audience", value, sizeof value))
            n += fmt(out + n, cap - n, "&%.*s", (int)len, pair);
        pair = next < end ? next + 1 : end;
    }
    return n >= cap;
}

static int github_token(const char *url, const char *credential, const char *audience, char *out,
                        size_t cap)
{
    char authorization[CLI_LOGIN_AUTH_HEADER_MAX], target[2048];
    if (github_url(target, sizeof target, url, audience))
        return -1;
    if (fmt(authorization, sizeof authorization, "Bearer %s", credential) >= sizeof authorization) {
        crypto_wipe(authorization, sizeof authorization);
        return -1;
    }
    const struct http1_header h[] = {
        {"Authorization", authorization}, {"Accept", "application/json"}, {"Connection", "close"}};
    const struct cli_remote_request q = {.method = "GET",
                                         .url = target,
                                         .description = "GitHub OIDC token",
                                         .headers = h,
                                         .count = 3,
                                         .total_timeout_ms = 5000};
    struct cli_remote_response r;
    int failed = cli_remote_request(&q, &r) || r.status / 100 != 2 ||
        !json_value_object_or_null(r.body, r.len) ||
        cli_login_json_string(r.body, r.len, "value", out, cap);
    crypto_wipe(authorization, sizeof authorization);
    cli_remote_response_clear();
    if (failed)
        return -1;
    const char *value = out;
    return ascii_trim_space(&value, strlen(out)) ? 0 : -1;
}

#define GCP_METADATA "http://metadata.google.internal"
static int gcp_token(const char *audience, char *out, size_t cap)
{
    const struct http1_header h[] = {{"Metadata-Flavor", "Google"}, {"Connection", "close"}};
    struct cli_remote_request q = {.method = "GET",
                                   .url = GCP_METADATA,
                                   .description = "GCP metadata",
                                   .headers = h,
                                   .count = 2,
                                   .timeout_ms = 5000,
                                   .response_header = "metadata-flavor"};
    struct cli_remote_response r;
    int detected = !cli_remote_request(&q, &r) && !strcmp(r.header, "Google");
    cli_remote_response_clear();
    if (!detected)
        return -1;
    char target[2048];
    if (fmt(target, sizeof target,
            GCP_METADATA "/computeMetadata/v1/instance/service-accounts/default/"
                         "identity?audience=%s&format=full",
            audience) >= sizeof target)
        return 1;
    q.url = target;
    if (cli_remote_request(&q, &r) || r.status / 100 != 2) {
        cli_remote_response_clear();
        return 1;
    }
    const char *jwt = r.body;
    size_t len = ascii_trim_space(&jwt, r.len);
    int failed = !len || len >= cap;
    if (!failed) {
        memcpy(out, jwt, len);
        out[len] = 0;
    }
    cli_remote_response_clear();
    return failed;
}

int cli_identity_provider(const char *audience, char *out, size_t cap)
{
    char raw[512], escaped[3 * sizeof raw];
    size_t n = ascii_trim_space(&audience, strlen(audience));
    if (n >= sizeof raw)
        return 1;
    memcpy(raw, audience, n);
    raw[n] = 0;
    if (cli_login_form_escape(escaped, sizeof escaped, raw))
        return 1;
    const char *url = getenv("ACTIONS_ID_TOKEN_REQUEST_URL");
    const char *token = getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN");
    if (url && *url && token && *token)
        return github_token(url, token, escaped, out, cap);
    if (cli_identity_aws_detect())
        return cli_identity_aws(escaped, out, cap);
    int gcp = gcp_token(escaped, out, cap);
    if (gcp >= 0)
        return gcp;
    const char *ecs = getenv("ECS_CONTAINER_METADATA_URI_V4");
    return ecs && *ecs ? cli_identity_aws(escaped, out, cap) : 1;
}
