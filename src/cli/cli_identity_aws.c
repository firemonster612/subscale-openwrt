/* Get the AWS provider token using environment, ECS or EC2 role credentials. */
/* Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "cli/cli_identity_aws.h"
#include "base/ascii.h"
#include "base/fmt.h"
#include "base/netaddr.h"
#include "base/url.h"
#include "cli/cli_https.h"
#include "cli/cli_identity_provider.h"
#include "cli/cli_login_keys.h"
#include "cli/cli_up.h"
#include "crypto/crypto.h"
#include "proto/http1.h"
#include "proto/json_value.h"
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#define EC2_METADATA "http://169.254.169.254"

static const char *env(const char *name)
{
    const char *value = getenv(name);
    return value ? value : "";
}

static int ec2_token(const char *base, const char *ttl, struct cli_remote_response *r)
{
    char url[512];
    if (fmt(url, sizeof url, "%s/latest/api/token", base) >= sizeof url)
        return -1;
    const struct http1_header h[] = {{"X-aws-ec2-metadata-token-ttl-seconds", ttl},
                                     {"Connection", "close"}};
    const struct cli_remote_request q = {.method = "PUT",
                                         .url = url,
                                         .description = "EC2 metadata token",
                                         .headers = h,
                                         .count = 2,
                                         .timeout_ms = 5000};
    return !cli_remote_request(&q, r) && r->status == 200 ? 0 : -1;
}

int cli_identity_aws_detect(void)
{
    struct cli_remote_response r;
    int found = !ec2_token(EC2_METADATA, "1", &r);
    cli_remote_response_clear();
    return found;
}

static int ec2_get(const char *base, const char *path, const char *token,
                   struct cli_remote_response *r)
{
    char target[768];
    if (fmt(target, sizeof target, "%s%s", base, path) >= sizeof target)
        return -1;
    const struct http1_header h[] = {{"Connection", "close"}, {"X-aws-ec2-metadata-token", token}};
    const struct cli_remote_request q = {.method = "GET",
                                         .url = target,
                                         .description = "EC2 metadata",
                                         .headers = h,
                                         .count = *token ? 2 : 1,
                                         .timeout_ms = 5000};
    return !cli_remote_request(&q, r) && r->status == 200 ? 0 : -1;
}

static int copy_credentials(struct wif_aws_credentials *c, const struct cli_remote_response *r)
{
    return !json_value_object_or_null(r->body, r->len) ||
        cli_login_json_string(r->body, r->len, "AccessKeyId", c->key, sizeof c->key) ||
        cli_login_json_string(r->body, r->len, "SecretAccessKey", c->secret, sizeof c->secret) ||
        cli_login_json_string(r->body, r->len, "Token", c->token, sizeof c->token) || !*c->key ||
        !*c->secret;
}

static int ec2_credentials(const char *base, const char *token, struct wif_aws_credentials *c)
{
    static const char prefix[] = "/latest/meta-data/iam/security-credentials/";
    struct cli_remote_response r;
    if (ec2_get(base, prefix, token, &r))
        return -1;
    const char *role = r.body;
    size_t len = ascii_trim_space(&role, r.len);
    char path[256];
    if (!len || fmt(path, sizeof path, "%s%.*s", prefix, (int)len, role) >= sizeof path)
        return -1;
    return ec2_get(base, path, token, &r) || copy_credentials(c, &r);
}

static int ec2_config_with_token(const char *base, const char *token, struct wif_aws_credentials *c)
{
    if (!*token && !strcmp(env("AWS_EC2_METADATA_V1_DISABLED"), "true"))
        return -1;
    struct cli_remote_response r;
    if (!*c->region &&
        (ec2_get(base, "/latest/dynamic/instance-identity/document", token, &r) ||
         !json_value_object_or_null(r.body, r.len) ||
         cli_login_json_string(r.body, r.len, "region", c->region, sizeof c->region)))
        return -1;
    return *c->key ? 0 : ec2_credentials(base, token, c);
}

static int ec2_config(struct wif_aws_credentials *c)
{
    if (!strcmp(env("AWS_EC2_METADATA_DISABLED"), "true"))
        return -1;
    const char *base = env("AWS_EC2_METADATA_SERVICE_ENDPOINT");
    if (!*base)
        base = EC2_METADATA;
    char token[512] = "";
    struct cli_remote_response r;
    int oversized =
        !ec2_token(base, "21600", &r) && fmt_copy(token, sizeof token, r.body) >= sizeof token;
    cli_remote_response_clear();
    int failed = oversized ? -1 : ec2_config_with_token(base, token, c);
    crypto_wipe(token, sizeof token);
    cli_remote_response_clear();
    return failed;
}

static int ecs_url(char *out, size_t cap)
{
    const char *relative = env("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI");
    if (*relative)
        return *relative != '/' || fmt(out, cap, "http://169.254.170.2%s", relative) >= cap;
    const char *full = env("AWS_CONTAINER_CREDENTIALS_FULL_URI");
    struct url_http url;
    if (url_http_split(&url, full) || fmt_copy(out, cap, full) >= cap)
        return -1;
    if (url.https)
        return 0;
    char host[64];
    fmt(host, sizeof host, "%.*s", (int)url.host_len, url.host);
    struct netaddr ip;
    return strcmp(host, "localhost") != 0 && strcmp(host, "169.254.170.2") != 0 &&
        strcmp(host, "169.254.170.23") != 0 && strcmp(host, "fd00:ec2::23") != 0 &&
        (netaddr_parse(&ip, host) || !netaddr_is_loopback(&ip));
}

static int ecs_credentials(struct wif_aws_credentials *c)
{
    char url[768], file[CLI_LOGIN_AUTH_HEADER_MAX];
    if (ecs_url(url, sizeof url))
        return -1;
    const char *auth_file = env("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE");
    const char *auth = env("AWS_CONTAINER_AUTHORIZATION_TOKEN");
    if (*auth_file) {
        size_t len;
        if (cli_login_file_read(auth_file, file, sizeof file, &len))
            return -1;
        auth = file;
    }
    const struct http1_header h[] = {{"Connection", "close"}, {"Authorization", auth}};
    const struct cli_remote_request q = {.method = "GET",
                                         .url = url,
                                         .description = "AWS container credentials",
                                         .headers = h,
                                         .count = *auth ? 2 : 1,
                                         .timeout_ms = 5000};
    struct cli_remote_response r;
    int failed = cli_remote_request(&q, &r) || r.status != 200 || copy_credentials(c, &r);
    cli_remote_response_clear();
    crypto_wipe(file, sizeof file);
    return failed;
}

static int aws_credentials(struct wif_aws_credentials *c)
{
    const char *region = env("AWS_REGION");
    if (!*region)
        region = env("AWS_DEFAULT_REGION");
    if (fmt_copy(c->region, sizeof c->region, region) >= sizeof c->region)
        return -1;
    const char *key = env("AWS_ACCESS_KEY_ID"), *secret = env("AWS_SECRET_ACCESS_KEY");
    if (*key || *secret) {
        if (!*key || !*secret || fmt_copy(c->key, sizeof c->key, key) >= sizeof c->key ||
            fmt_copy(c->secret, sizeof c->secret, secret) >= sizeof c->secret ||
            fmt_copy(c->token, sizeof c->token, env("AWS_SESSION_TOKEN")) >= sizeof c->token)
            return -1;
    } else if (*env("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI") ||
               *env("AWS_CONTAINER_CREDENTIALS_FULL_URI")) {
        if (ecs_credentials(c))
            return -1;
    }
    return *c->key && *c->region ? 0 : ec2_config(c);
}

int cli_identity_aws(const char *audience, char *out, size_t cap)
{
    struct wif_aws_credentials c = {0};
    int failed = aws_credentials(&c) || cli_identity_aws_sts(&c, audience, out, cap);
    crypto_wipe(&c, sizeof c);
    return failed;
}
