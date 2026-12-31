/* Serve the cert command's demo page with a LocalAPI certificate for the TLS SNI.
 * After Tailscale v1.104.7. Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "acme/acme_crypto.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/html.h"
#include "base/loop.h"
#include "cli/cli.h"
#include "cli/cli_cert.h"
#include "cli/cli_http.h"
#include "cli/cli_http_server.h"
#include "cli/cli_json.h"
#include "cli/cli_out.h"
#include "cli/cli_status.h"
#include "proto/http1.h"
#include "proto/http_date.h"
#include "proto/json_value.h"
#include "proto/tls.h"
#include <errno.h>
#include <openssl/ssl.h>
#include <openssl/tls1.h>
#include <openssl/types.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

static int expand_name(const char *label, char name[ACME_DOMAIN_MAX])
{
    if (!*label || strlen(label) >= ACME_DOMAIN_MAX - 1 || strchr(label, '.'))
        return 0;
    struct lc_response r;
    if (lc_get(cli_status_path(CLI_STATUS_WITHOUT_PEERS), &r))
        return 0;
    struct cli_json_view domains = cli_json_get(lc_json(&r), "CertDomains"), domain;
    size_t cursor = 0, len = strlen(label);
    while ((domain = cli_json_item(domains, &cursor)).json)
        if (!json_value_string(domain.json, domain.len, name, ACME_DOMAIN_MAX) &&
            !strncmp(name, label, len) && name[len] == '.' && name[len + 1])
            return 1;
    return 0;
}

static int demo_certificate(SSL *ssl, void *ctx)
{
    (void)ctx;
    const char *name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    if (!name || !*name)
        return 0;
    char expanded[ACME_DOMAIN_MAX];
    if (expand_name(name, expanded))
        name = expanded;
    struct lc_response r;
    const char *cert = cli_cert_fetch(name, 0, &r);
    if (!cert)
        return 0;
    size_t key_len = (size_t)(cert - r.body);
    return tls_use_pem(ssl, cert, r.len - key_len, r.body, key_len);
}

struct demo_request {
    char path[HTTP1_LINE_MAX], host[ACME_DOMAIN_MAX];
    int get, head;
};

static int demo_header(void *ctx, const char *name, const char *value)
{
    struct demo_request *r = ctx;
    if (!strcmp(name, ":method")) {
        r->get = !strcmp(value, "GET");
        r->head = !strcmp(value, "HEAD");
    } else if (!strcmp(name, ":path")) {
        size_t len = strcspn(value, "?");
        if (len >= sizeof r->path)
            return -1;
        memcpy(r->path, value, len);
        r->path[len] = 0;
    } else if (!strcmp(name, "host"))
        return fmt_copy(r->host, sizeof r->host, value) >= sizeof r->host;
    return 0;
}

static void redirect_html(char *out, size_t cap, const char *location)
{
    size_t n = fmt(out, cap, "<a href=\"");
    for (const char *p = location; *p; p++) {
        const char *entity = html_entity((unsigned char)*p);
        n += fmt(out + n, cap - n, "%.*s", entity ? (int)strlen(entity) : 1, entity ? entity : p);
    }
    fmt(out + n, cap - n, "\">Temporary Redirect</a>.\n\n");
}

static void demo_reply(SSL *ssl, const struct demo_request *request, unsigned minor)
{
    static const char hello[] = "<h1>Hello from Tailscale</h1>It works.";
    char domain[ACME_DOMAIN_MAX], location[ACME_DOMAIN_MAX + HTTP1_LINE_MAX + 8];
    char redirect[6 * sizeof location + 40], length[24], date[30], head[HTTP1_LINE_MAX * 2];
    struct http1_header headers[] = {
        {"Content-Type", "text/html; charset=utf-8"},
        {"Content-Length", length},
        {"Connection", "close"},
        {"Date", date},
        {"Location", location},
    };
    unsigned status = 200;
    size_t count = 4;
    const char *body = hello;
    if (request->get && expand_name(request->host, domain)) {
        fmt(location, sizeof location, "https://%s%s", domain, request->path);
        redirect_html(redirect, sizeof redirect, location);
        status = 307;
        count++;
        body = redirect;
    }
    fmt(length, sizeof length, "%zu", strlen(body));
    if (http_date_format(date, loop_wall_clock().tv_sec))
        return;
    size_t n = http1_response_head_version(head, sizeof head, minor, status, headers, count);
    if (n && SSL_write(ssl, head, (int)n) == (int)n && !request->head)
        (void)SSL_write(ssl, body, (int)strlen(body));
}

static void demo_connection(int fd, void *ctx)
{
    struct demo_request request = {0};
    struct http1 parser;
    uint8_t input[2048];
    alarm(60);
    SSL *ssl = SSL_new(ctx);
    if (!ssl)
        return;
    if (SSL_set_fd(ssl, fd) && SSL_accept(ssl) == 1) {
        http1_init_request(&parser, demo_header, NULL, &request);
        int n;
        while ((n = SSL_read(ssl, input, sizeof input)) > 0) {
            size_t used;
            int state = http1_feed(&parser, input, (size_t)n, &used);
            if (state == HTTP1_DONE)
                demo_reply(ssl, &request, parser.minor);
            if (state != HTTP1_MORE)
                break;
        }
        (void)SSL_shutdown(ssl);
    }
    SSL_free(ssl);
}

int cli_cert_demo(int argc, char **argv)
{
    if (argc > 1)
        return cli_fail("too many arguments; max 1 allowed with --serve-demo (the listen address)");
    const char *address = argc ? argv[0] : ":443";
    cli_log_time();
    fd_printf(2, "running TLS server on %s ...\n", address);
    int fd = cli_http_listen(*address ? address : ":443");
    if (fd < 0)
        return 1;
    SSL_CTX *tls = tls_context_new(TLS_server_method());
    if (!tls) {
        close(fd);
        return cli_fail("could not initialize TLS");
    }
    SSL_CTX_set_cert_cb(tls, demo_certificate, NULL);
    int error = loop_init();
    if (error) {
        error = errno;
        close(fd);
    } else
        error = cli_http_serve(fd, demo_connection, tls);
    SSL_CTX_free(tls);
    return error ? cli_fail("accept tcp: %s", go_errno_text(error)) : 0;
}
