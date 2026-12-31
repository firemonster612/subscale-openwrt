/* Stream generic debug LocalAPI responses and Go-compatible verbose HTTP output. */
#include "base/ascii.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "cli/cli.h"
#include "cli/cli_debug.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_out.h"
#include "proto/http1.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

struct proxy_header {
    char name[64], value[1024];
};
struct proxy_response {
    struct http1 parser;
    struct proxy_header headers[24];
    size_t count;
    int verbose;
};

static int header(void *ctx, const char *name, const char *value)
{
    struct proxy_response *r = ctx;
    if (!r->verbose || !strcmp(name, "transfer-encoding"))
        return 0;
    if (r->count == sizeof r->headers / sizeof r->headers[0])
        return -1;
    struct proxy_header *h = &r->headers[r->count++];
    if (fmt_copy(h->name, sizeof h->name, name) >= sizeof h->name ||
        fmt_copy(h->value, sizeof h->value, value) >= sizeof h->value)
        return -1;
    for (size_t i = 0; h->name[i]; i++)
        if (!i || h->name[i - 1] == '-')
            h->name[i] = ascii_to_upper(h->name[i]);
    return 0;
}

static int headers_done(void *ctx)
{
    struct proxy_response *r = ctx;
    if (!r->verbose) {
        if (r->parser.status < 200 || r->parser.status > 299)
            fd_printf(2, "# Response status %u %s\n", r->parser.status,
                      http1_reason(r->parser.status));
        return 0;
    }
    fd_printf_stdout("HTTP/1.1 %u %s\r\n", r->parser.status, http1_reason(r->parser.status));
    if (r->parser.chunked)
        cli_out(LIT("Transfer-Encoding: chunked\r\n"));
    const char *after = "";
    for (size_t i = 0; i < r->count; i++) {
        struct proxy_header *best = NULL;
        for (size_t j = 0; j < r->count; j++) {
            struct proxy_header *h = &r->headers[j];
            if (strcmp(h->name, after) > 0 && (!best || strcmp(h->name, best->name) < 0))
                best = h;
        }
        if (!best)
            break;
        cli_out(best->name, strlen(best->name));
        cli_out(LIT(": "));
        cli_out(best->value, strlen(best->value));
        cli_out(LIT("\r\n"));
        after = best->name;
    }
    cli_out(LIT("\r\n"));
    return 0;
}

static int output(void *ctx, const uint8_t *text, size_t n)
{
    struct proxy_response *r = ctx;
    if (r->verbose && r->parser.chunked)
        fd_printf_stdout("%zx\r\n", n);
    cli_out((const char *)text, n);
    if (r->verbose && r->parser.chunked)
        cli_out(LIT("\r\n"));
    return 0;
}

int cli_debug_proxy(const char *method, const char *path, const char *body, size_t len)
{
    const struct lc_request q = {
        .method = method, .path = path, .body = body, .length = (int64_t)len};
    struct proxy_response r = {.verbose = cli_flag_bool("v", 0)};
    http1_init(&r.parser, header, output, &r);
    r.parser.headers_done = headers_done;
    if (lc_exchange(&q, &r.parser))
        return 1;
    if (r.verbose && r.parser.chunked && !r.parser.no_body)
        cli_out(LIT("0\r\n\r\n"));
    return r.parser.status >= 200 && r.parser.status < 300
        ? 0
        : cli_fail("%u %s", r.parser.status, http1_reason(r.parser.status));
}
