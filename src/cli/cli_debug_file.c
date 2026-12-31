/* Read, list and delete Taildrop inbox files through the debug root flag. */
#include "base/fmt.h"
#include "base/lit.h"
#include "base/parse.h"
#include "base/url.h"
#include "cli/cli.h"
#include "cli/cli_debug.h"
#include "cli/cli_http.h"
#include "cli/cli_out.h"
#include <stdint.h>
#include <string.h>

/* A file's Content-Length, and whether it was logged. */
struct debug_file_response {
    int64_t size;
    uint8_t logged;
};

static int file_header(void *ctx, const char *name, const char *value)
{
    struct debug_file_response *r = ctx;
    uint64_t n;
    if (!strcmp(name, "content-length") && !parse_u64(value, strlen(value), 10, &n) &&
        n <= INT64_MAX)
        r->size = (int64_t)n;
    return 0;
}

static int file_body(void *ctx, const uint8_t *s, size_t n)
{
    struct debug_file_response *r = ctx;
    if (!r->logged) {
        cli_log_time();
        fd_printf(2, "Size: %lld\n", (long long)r->size);
        r->logged = 1;
    }
    cli_out((const char *)s, n);
    return 0;
}

int cli_debug_file(const char *name)
{
    struct lc_response response;
    if (!strcmp(name, "get")) {
        if (lc_get("/localapi/v0/files/", &response) ||
            cli_out_json(response.body, response.len, "\t", ""))
            return 1;
        cli_out(LIT("\n"));
        return 0;
    }
    const char *method = "GET";
    if (!strncmp(name, LIT("delete:"))) {
        method = "DELETE";
        name += 7;
    }
    char escaped[1536], path[1600];
    if (url_escape(escaped, sizeof escaped, name))
        return cli_fail("file name too long");
    fmt(path, sizeof path, "/localapi/v0/files/%s", escaped);
    const struct lc_request q = {.method = method, .path = path};
    if (*method == 'D')
        return lc_expect(&q, 204, &response);
    struct debug_file_response r = {.size = -1};
    struct lc_sink sink = {.header = file_header, .body = file_body, .ctx = &r};
    if (lc_stream(&q, 200, &sink))
        return 1;
    if (!r.logged) {
        cli_log_time();
        fd_printf(2, "Size: %lld\n", (long long)r.size);
    }
    return 0;
}
