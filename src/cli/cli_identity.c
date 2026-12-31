/* Exchange an OIDC identity token for a Tailscale access token, then an auth key. */
/* Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "cli/cli_identity.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "cli/cli.h"
#include "cli/cli_frame.h"
#include "cli/cli_https.h"
#include "cli/cli_identity_provider.h"
#include "cli/cli_login_keys.h"
#include "cli/cli_up.h"
#include "crypto/crypto.h"
#include "prefs/ipn_prefs.h"
#include <stddef.h>
#include <string.h>

static int exchange_jwt(const char *url, const char *id, const char *jwt,
                        struct cli_login_token *token)
{
    char client[3 * CLI_LOGIN_BASE_MAX], encoded[3 * CLI_LOGIN_TOKEN_MAX];
    if (cli_login_form_escape(client, sizeof client, id) ||
        cli_login_form_escape(encoded, sizeof encoded, jwt)) {
        crypto_wipe(encoded, sizeof encoded);
        return cli_fail("failed to exchange JWT for access token: %s", cli_error_text());
    }
    char body[sizeof client + sizeof encoded + 64];
    fmt(body, sizeof body, "client_id=%s&code=&grant_type=authorization_code&jwt=%s", client,
        encoded);
    struct cli_remote_response r;
    int error = cli_login_token_post(CLI_LOGIN_WIF, url, body, "Basic Og==", token, &r);
    if (error) {
        cli_clear_error();
        error = cli_login_token_post(CLI_LOGIN_WIF, url, body, NULL, token, &r);
    }
    crypto_wipe(encoded, sizeof encoded);
    crypto_wipe(body, sizeof body);
    if (error && r.status && (r.status / 100 != 2 || strstr(cli_error_text(), "oauth2: \"")))
        error = cli_fail(
            "failed to exchange JWT for access token: token exchange failed with status %u: %s",
            r.status, r.body);
    else if (error)
        error = cli_fail(
            "failed to exchange JWT for access token: unexpected token exchange request error: %s",
            cli_error_text());
    cli_remote_response_clear();
    return error;
}

static int mint_key(const struct ipn_prefs *p, const char *client, const char *jwt, char *out)
{
    if (!cli_login_has_tags(p))
        return cli_fail("federated identity authkeys require --advertise-tags");
    const char *query = strchr(client, '?');
    size_t n = query ? (size_t)(query - client) : strlen(client);
    char id[CLI_LOGIN_BASE_MAX];
    if (n >= sizeof id)
        return cli_fail("federated client ID too long");
    fmt(id, sizeof id, "%.*s", (int)n, client);
    struct cli_login_attributes attrs;
    fmt_copy(attrs.base, sizeof attrs.base,
             *p->control_url ? p->control_url : TS_DEFAULT_CONTROL_URL);
    if (cli_login_attributes(&attrs, query ? query + 1 : NULL, CLI_LOGIN_WIF)) {
        const char *error = cli_error_text();
        if (!strncmp(error, LIT("invalid URL escape")) ||
            !strncmp(error, LIT("invalid semicolon separator in query")))
            return cli_fail("failed to parse optional config attributes: failed to parse optional "
                            "config attributes: %s",
                            error);
        return cli_fail("failed to parse optional config attributes: %s", error);
    }
    char url[CLI_LOGIN_URL_MAX];
    fmt(url, sizeof url, "%s/api/v2/oauth/token-exchange", attrs.base);
    struct cli_login_token token;
    int failed = exchange_jwt(url, id, jwt, &token);
    char auth[CLI_LOGIN_AUTH_HEADER_MAX];
    if (!failed)
        failed = cli_login_basic(auth, sizeof auth, token.access, "");
    crypto_wipe(&token, sizeof token);
    if (failed) {
        crypto_wipe(auth, sizeof auth);
        return 1;
    }
    failed = cli_login_create_key(&attrs, p, auth, "tailscale-cli-identity-federation", out);
    crypto_wipe(auth, sizeof auth);
    if (failed)
        return cli_fail("unexpected error while creating authkey: %s", cli_error_text());
    return *out ? 0 : cli_fail("received empty authkey from control server");
}

int cli_identity_key(const struct ipn_prefs *p, char *out)
{
    char file[CLI_LOGIN_TOKEN_MAX];
    const char *jwt = cli_flag_str("id-token", "");
    const char *client = cli_flag_str("client-id", "");
    int failed = 0;
    if (!strncmp(jwt, LIT("file:"))) {
        size_t n;
        failed = cli_login_file_read(jwt + sizeof "file:" - 1, file, sizeof file, &n);
        jwt = file;
    }
    if (!failed && *client && !*jwt) {
        const char *audience = cli_flag_str("audience", "");
        if (!*audience)
            failed = cli_fail("federated identity requires either an ID token or an audience");
        else if (cli_identity_provider(audience, file, sizeof file))
            failed = cli_fail("federated identity authkeys require --id-token");
        jwt = file;
    }
    if (!failed && *client)
        failed = mint_key(p, client, jwt, out);
    crypto_wipe(file, sizeof file);
    return failed;
}
