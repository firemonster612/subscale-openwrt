/* Resolve a tskey-client secret through OAuth client credentials and CreateKey. */
/* Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "cli/cli_oauth.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "cli/cli.h"
#include "cli/cli_frame.h"
#include "cli/cli_https.h"
#include "cli/cli_login_keys.h"
#include "cli/cli_up.h"
#include "crypto/crypto.h"
#include "tka/tka_authkey.h"
#include <stddef.h>
#include <string.h>
#include <strings.h>

int cli_oauth_secret(const char *key)
{
    return !strncmp(key, LIT("tskey-client-"));
}

static int obtain_token(const char *base, const char *secret, struct cli_login_token *token)
{
    static const char grant[] = "grant_type=client_credentials";
    static const char id[] = "some-client-id";
    char escaped[CLI_LOGIN_AUTH_HEADER_MAX], authorization[CLI_LOGIN_AUTH_HEADER_MAX];
    char url[CLI_LOGIN_URL_MAX];
    if (cli_login_form_escape(escaped, sizeof escaped, secret) ||
        cli_login_basic(authorization, sizeof authorization, id, escaped)) {
        crypto_wipe(escaped, sizeof escaped);
        return 1;
    }
    fmt(url, sizeof url, "%s/api/v2/oauth/token", base);
    struct cli_remote_response r;
    int error = cli_login_token_post(CLI_LOGIN_OAUTH, url, grant, authorization, token, &r);
    crypto_wipe(authorization, sizeof authorization);
    if (error) {
        char body[sizeof escaped + 96];
        fmt(body, sizeof body, "client_id=%s&client_secret=%s&%s", id, escaped, grant);
        cli_clear_error();
        error = cli_login_token_post(CLI_LOGIN_OAUTH, url, body, NULL, token, &r);
        crypto_wipe(body, sizeof body);
    }
    crypto_wipe(escaped, sizeof escaped);
    cli_remote_response_clear();
    return error;
}

static int mint_key(const struct ipn_prefs *p, const char *input, char *out)
{
    if (!cli_login_has_tags(p))
        return cli_fail("oauth authkeys require --advertise-tags");
    struct cli_login_attributes attrs = {.base = "https://api.tailscale.com"};
    const char *query = strchr(input, '?');
    if (cli_login_attributes(&attrs, query ? query + 1 : NULL, CLI_LOGIN_OAUTH))
        return 1;
    size_t len = query ? (size_t)(query - input) : strlen(input);
    char secret[CLI_LOGIN_AUTH_HEADER_MAX];
    if (len >= sizeof secret)
        return cli_fail("OAuth client secret too long");
    fmt(secret, sizeof secret, "%.*s", (int)len, input);
    struct cli_login_token token;
    int failed = obtain_token(attrs.base, secret, &token);
    crypto_wipe(secret, sizeof secret);
    if (failed) {
        crypto_wipe(&token, sizeof token);
        return cli_fail("Post \"%s" CLI_LOGIN_KEYS_PATH "\": %s", attrs.base, cli_error_text());
    }
    const char *type = token.type;
    if (!*type || !strcasecmp(type, "bearer"))
        type = "Bearer";
    else if (!strcasecmp(type, "basic"))
        type = "Basic";
    else if (!strcasecmp(type, "mac"))
        type = "MAC";
    char auth[CLI_LOGIN_AUTH_HEADER_MAX + sizeof token.type];
    fmt(auth, sizeof auth, "%s %s", type, token.access);
    failed = cli_login_create_key(&attrs, p, auth, "tailscale-cli", out);
    crypto_wipe(&token, sizeof token);
    crypto_wipe(auth, sizeof auth);
    return failed;
}

int cli_oauth_key(const struct ipn_prefs *p, const char *auth_key, char *out)
{
    if (*auth_key)
        return cli_oauth_secret(auth_key) ? mint_key(p, auth_key, out) : 0;
    char file[TKA_AUTHKEY_MAX + 1];
    const char *secret = cli_flag_str("client-secret", "");
    int failed = 0;
    if (!strncmp(secret, LIT("file:"))) {
        size_t n;
        failed = cli_auth_key_read(secret + sizeof "file:" - 1, file, &n);
        secret = file;
    }
    if (!failed && cli_oauth_secret(secret))
        failed = mint_key(p, secret, out);
    else if (!failed && fmt_copy(out, TKA_AUTHKEY_MAX + 1, secret) > TKA_AUTHKEY_MAX)
        failed = cli_fail("auth key too long");
    crypto_wipe(file, sizeof file);
    return failed;
}
