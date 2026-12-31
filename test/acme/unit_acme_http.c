/* acme_http_start accepts an http or https URL with a host and an optional port, and
 * refuses the rest before any lookup. */
#include "../support/check.h"
#include "acme/acme_http.h"
#include "acme/acme_order.h"
#include "base/loop.h"
#include "base/resolve.h"
#include <stddef.h>

static void unexpected(void *ctx, const struct acme_response *r)
{
    (void)ctx;
    (void)r;
    CHECK(!"a canceled ACME exchange completed");
}
static int start(const char *url)
{
    const struct acme_action a = {.method = "POST", .url = url, .body = "{}", .len = 2};
    int rc = acme_http_start(&a, unexpected, NULL);
    acme_http_cancel();
    return rc;
}
int main(void)
{
    CHECK(!loop_init() && !resolve_init(NULL, NULL));
    static const char *const good[] = {"https://acme.test/directory", "http://127.0.0.1:14000/dir",
                                       "https://[::1]:14000/x", "https://127.0.0.1",
                                       "https://127.0.0.1?q"};
    for (unsigned i = 0; i < sizeof good / sizeof *good; i++)
        CHECK(!start(good[i]));
    static const char *const bad[] = {
        "ftp://acme.test/x", "https:///x",       "https://h:0/x",    "https://h:/x",
        "https://h:65536/x", "https://user@h/x", "https://h/x#f",    "https://h\\\\x",
        "https://h/a b",     "https://[::1/x",   "https://[::1]x/y", "HTTPS://acme.test/x"};
    for (unsigned i = 0; i < sizeof bad / sizeof *bad; i++)
        CHECK(start(bad[i]) == -1);
    return 0;
}
