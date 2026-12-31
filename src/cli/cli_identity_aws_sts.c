/* Sign and send AWS Query's STS GetWebIdentityToken request. */
#include "base/ascii.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/lit.h"
#include "base/url.h"
#include "cli/cli_https.h"
#include "cli/cli_identity_aws.h"
#include "crypto/crypto.h"
#include "proto/http1.h"
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define STS_CONTENT_TYPE "application/x-www-form-urlencoded"

struct sts_request {
    char url[768], host[272], body[1792], stamp[17], authorization[448];
};

static void hash_text(char out[65], const char *text)
{
    uint8_t hash[32];
    crypto_sha256(hash, text, strlen(text));
    hex_encode(out, hash, sizeof hash);
}

static void sign_message(char out[65], const struct wif_aws_credentials *c, const char *stamp,
                         const char *message)
{
    char secret[sizeof c->secret + 4];
    size_t n = fmt(secret, sizeof secret, "AWS4%s", c->secret);
    uint8_t key[32], next[32];
    crypto_hmac_sha256(key, secret, n, stamp, 8);
    crypto_hmac_sha256(next, key, sizeof key, c->region, strlen(c->region));
    crypto_hmac_sha256(key, next, sizeof next, "sts", 3);
    crypto_hmac_sha256(next, key, sizeof key, "aws4_request", 12);
    crypto_hmac_sha256(key, next, sizeof next, message, strlen(message));
    hex_encode(out, key, sizeof key);
    crypto_wipe(secret, sizeof secret);
    crypto_wipe(key, sizeof key);
    crypto_wipe(next, sizeof next);
}

static int sts_endpoint(struct sts_request *r, const char *region)
{
    for (const char *p = region; *p; p++)
        if (!ascii_is_alnum(*p) && *p != '-')
            return -1;
    const char *url = getenv("AWS_ENDPOINT_URL_STS");
    if (!url || !*url)
        url = getenv("AWS_ENDPOINT_URL");
    if (url && *url) {
        if (fmt_copy(r->url, sizeof r->url, url) >= sizeof r->url)
            return -1;
    } else
        fmt(r->url, sizeof r->url, "https://sts.%s.amazonaws.com%s", region,
            !strncmp(region, LIT("cn-")) ? ".cn" : "");
    struct url_http parsed;
    if (url_http_split(&parsed, r->url) || parsed.authority_len >= sizeof r->host ||
        (*parsed.rest && strcmp(parsed.rest, "/") != 0))
        return -1;
    fmt(r->host, sizeof r->host, "%.*s", (int)parsed.authority_len, parsed.authority);
    return 0;
}

static void authorize(struct sts_request *r, const struct wif_aws_credentials *c)
{
    char digest[65], query[sizeof c->token + 512], scope[96], message[192];
    const char *signed_headers = *c->token ? "content-type;host;x-amz-date;x-amz-security-token"
                                           : "content-type;host;x-amz-date";
    hash_text(digest, r->body);
    fmt(query, sizeof query,
        "POST\n/\n\ncontent-type:" STS_CONTENT_TYPE "\nhost:%s\nx-amz-date:%s\n%s%s%s\n%s\n%s",
        r->host, r->stamp, *c->token ? "x-amz-security-token:" : "", c->token,
        *c->token ? "\n" : "", signed_headers, digest);
    hash_text(digest, query);
    fmt(scope, sizeof scope, "%.8s/%s/sts/aws4_request", r->stamp, c->region);
    fmt(message, sizeof message, "AWS4-HMAC-SHA256\n%s\n%s\n%s", r->stamp, scope, digest);
    sign_message(digest, c, r->stamp, message);
    fmt(r->authorization, sizeof r->authorization,
        "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s", c->key, scope,
        signed_headers, digest);
    crypto_wipe(query, sizeof query);
}

static int timestamp(char stamp[17])
{
    char date[32];
    if (fmt_time(date, sizeof date, time(NULL), 0, 0) != 20)
        return -1;
    size_t n = 0;
    for (const char *p = date; *p; p++)
        if (*p != ':' && *p != '-')
            stamp[n++] = *p;
    stamp[n] = 0;
    return 0;
}

static int copy_token(const char *body, char *out, size_t cap)
{
    static const char open[] = "<WebIdentityToken>";
    const char *start = strstr(body, open);
    if (!start)
        return -1;
    start += sizeof open - 1;
    const char *end = strstr(start, "</WebIdentityToken>");
    size_t n = end ? ascii_trim_space(&start, (size_t)(end - start)) : 0;
    if (!n || n >= cap)
        return -1;
    memcpy(out, start, n);
    out[n] = 0;
    return 0;
}

int cli_identity_aws_sts(const struct wif_aws_credentials *c, const char *audience, char *out,
                         size_t cap)
{
    struct sts_request r;
    if (sts_endpoint(&r, c->region) || timestamp(r.stamp) ||
        fmt(r.body, sizeof r.body,
            "Action=GetWebIdentityToken&Audience.member.1=%s&DurationSeconds=300&SigningAlgorithm="
            "ES384&Version=2011-06-15",
            audience) >= sizeof r.body)
        return -1;
    authorize(&r, c);
    const struct http1_header h[] = {{"Content-Type", STS_CONTENT_TYPE},
                                     {"X-Amz-Date", r.stamp},
                                     {"Authorization", r.authorization},
                                     {"Connection", "close"},
                                     {"X-Amz-Security-Token", c->token}};
    const struct cli_remote_request q = {.method = "POST",
                                         .url = r.url,
                                         .description = "AWS STS identity token",
                                         .headers = h,
                                         .count = *c->token ? 5 : 4,
                                         .body = r.body,
                                         .length = strlen(r.body),
                                         .timeout_ms = 10000};
    struct cli_remote_response response;
    int failed = cli_remote_request(&q, &response) || response.status / 100 != 2 ||
        copy_token(response.body, out, cap);
    crypto_wipe(r.authorization, sizeof r.authorization);
    cli_remote_response_clear();
    return failed ? -1 : 0;
}
