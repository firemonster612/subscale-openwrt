/* Start the login/readonly server and own any web preference set for it.
 * After Tailscale v1.104.7 cmd/tailscale/cli/web.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "cli/cli_web.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/path.h"
#include "cli/cli.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_http_server.h"
#include "cli/cli_json.h"
#include "cli/cli_status.h"
#include "proto/tls.h"
#include <errno.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/types.h>
#include <openssl/x509.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

void cli_web_log(const char *message)
{
    char when[40];
    fmt_time_local(when, sizeof when, time(NULL), 0);
    when[4] = when[7] = '/';
    when[10] = ' ';
    when[19] = 0;
    fd_printf(2, "%s %s\n", when, message);
}

static int web_tls(struct cli_web_server *server)
{
    const char *pem = getenv("TLS_CRT_PEM"), *key = getenv("TLS_KEY_PEM");
    if ((!pem || !*pem) && (!key || !*key))
        return 0;
    if (!pem || !*pem || !key || !*key) {
        cli_web_log("tlsConfigFromEnvironment: TLS_CRT_PEM and TLS_KEY_PEM are both required");
        return 1;
    }
    SSL_CTX *ctx = tls_context_new(TLS_server_method());
    BIO *cert = BIO_new_mem_buf(pem, -1), *private = BIO_new_mem_buf(key, -1);
    X509 *leaf = cert ? PEM_read_bio_X509_AUX(cert, NULL, NULL, NULL) : NULL;
    EVP_PKEY *secret = private ? PEM_read_bio_PrivateKey(private, NULL, NULL, (void *)"") : NULL;
    const char *error = NULL;
    if (!leaf)
        error = strstr(pem, "-----BEGIN CERTIFICATE-----")
            ? "tls: failed to parse certificate"
            : "tls: failed to find any PEM data in certificate input";
    else if (!secret)
        error = strstr(key, "-----BEGIN ") ? "tls: failed to parse private key"
                                           : "tls: failed to find any PEM data in key input";
    else if (!X509_check_private_key(leaf, secret))
        error = "tls: private key does not match public key";
    int ok =
        !error && ctx && SSL_CTX_use_certificate(ctx, leaf) && SSL_CTX_use_PrivateKey(ctx, secret);
    if (ok) {
        X509 *chain;
        while ((chain = PEM_read_bio_X509(cert, NULL, NULL, NULL))) {
            if (!SSL_CTX_add_extra_chain_cert(ctx, chain)) {
                X509_free(chain);
                ok = 0;
                break;
            }
        }
    }
    X509_free(leaf);
    EVP_PKEY_free(secret);
    BIO_free(cert);
    BIO_free(private);
    if (!ok) {
        char message[256];
        if (!error)
            error = ERR_reason_error_string(ERR_peek_last_error());
        fmt(message, sizeof message, "tlsConfigFromEnvironment: %s",
            error ? error : "could not load TLS key pair");
        cli_web_log(message);
        SSL_CTX_free(ctx);
    } else {
        server->tls = ctx;
    }
    ERR_clear_error();
    return !ok;
}

static int set_web_client(int enable)
{
    const char *body = enable ? "{\"RunWebClientSet\":true,\"RunWebClient\":true}"
                              : "{\"RunWebClientSet\":true,\"RunWebClient\":false}";
    const struct lc_request q = {
        .method = "PATCH",
        .path = "/localapi/v0/prefs",
        .body = body,
        .length = (int64_t)strlen(body),
    };
    struct lc_response r;
    return lc_expect(&q, 200, &r);
}

static int start_web_client(const struct cli_status *st)
{
    struct lc_response r;
    if (!lc_get("/localapi/v0/prefs", &r) &&
        cli_json_true(cli_json_get(lc_json(&r), "RunWebClient")))
        return 0;
    cli_clear_error();
    char endpoint[NETADDR_PORT_TEXT_MAX] = "invalid AddrPort";
    if (st && st->self.nips) {
        struct netaddr address = st->self.ips[0];
        address.port = 5252;
        netaddr_format_port(&address, endpoint, sizeof endpoint);
    }
    char message[128];
    fmt(message, sizeof message, "starting tailscaled web client at http://%s", endpoint);
    cli_web_log(message);
    if (set_web_client(1)) {
        char error[CLI_ERROR_MAX];
        fmt_copy(error, sizeof error, cli_error_text());
        cli_fail("starting web client in tailscaled: %s", error);
        return -1;
    }
    return 1;
}

static int run_server(struct cli_web_server *server)
{
    const char *listen = cli_flag_str("listen", "localhost:8088");
    char message[CLI_WEB_TARGET_MAX];
    const char *target = listen;
    if (!server->tls && !strchr(listen, ':'))
        target = ":";
    fmt(message, sizeof message, "web server running on: %s://%s%s", server->tls ? "https" : "http",
        !server->tls && *target == ':' ? "127.0.0.1" : "", target);
    cli_web_log(message);
    int fd = cli_http_listen(listen);
    if (fd < 0)
        return 1;
    if (loop_init() || loop_stop_on_interrupt()) {
        int error = errno;
        close(fd);
        return cli_fail("listen tcp: %s", go_errno_text(error));
    }
    int error = cli_http_serve(fd, cli_web_connection, server);
    return error ? cli_fail("accept tcp: %s", go_errno_text(error)) : 0;
}

int cli_web(int argc, char **argv)
{
    if (cli_reject_args(argc, argv))
        return 1;
    const struct cli_status *st = cli_get_status(CLI_STATUS_WITHOUT_PEERS);
    cli_clear_error();
    struct cli_web_server server = {
        .cgi = cli_flag_bool("cgi", 0),
        .readonly = cli_flag_bool("readonly", 0),
        .origin = cli_flag_str("origin", ""),
    };
    const char *prefix = cli_flag_str("prefix", "");
    char clean[CLI_WEB_TARGET_MAX];
    if (*prefix) {
        if (fmt_copy(clean, sizeof clean, prefix) >= sizeof clean - 1)
            return cli_fail("URL prefix is too long");
        path_clean(clean);
        prefix = clean + strspn(clean, "/\\");
        memmove(clean + 1, prefix, strlen(prefix) + 1);
        clean[0] = '/';
        prefix = clean;
    }
    server.prefix = prefix;
    if (!server.cgi && web_tls(&server))
        return 1;
    int started = server.readonly ? 0 : start_web_client(st);
    if (started < 0) {
        SSL_CTX_free(server.tls);
        return 1;
    }
    cli_web_metric(server.readonly ? "web_readonly_client_initialization"
                                   : "web_login_client_initialization");
    if (server.cgi) {
        cli_web_cgi(&server);
        return 0;
    }
    int result = run_server(&server);
    SSL_CTX_free(server.tls);
    if (!result)
        cli_web_log("web.Server: shutting down");
    if (started && !result) {
        cli_web_log("stopping tailscaled web client");
        if (set_web_client(0)) {
            char message[CLI_ERROR_MAX + 40];
            fmt(message, sizeof message, "stopping tailscaled web client: %s", cli_error_text());
            cli_web_log(message);
        }
    }
    return result;
}
