/* URL splitting, reference resolution, and query decoding. */
#include "../support/check.h"
#include "base/url.h"
#include <string.h>

static void split(void)
{
    struct url_http u;
    CHECK(!url_http_split(&u, "https://[::1]:8443/dns?x"));
    CHECK(u.https && u.port == 8443 && u.host_len == 3 && !memcmp(u.host, "::1", 3));
    CHECK(u.authority_len == 10 && !memcmp(u.authority, "[::1]:8443", 10) &&
          !strcmp(u.rest, "/dns?x"));
    CHECK(!url_http_split(&u, "http://example.com?q") && !u.https && u.port == 80);
    CHECK(u.host_len == 11 && u.authority_len == 11 && !strcmp(u.rest, "?q"));
    CHECK(!url_http_split(&u, "http://h:08#f") && u.port == 8 && !strcmp(u.rest, "#f"));
    static const char *const bad[] = {
        "ftp://h",   "http://",    "http://:80",     "http://[]",   "http://[::1", "http://[::1]x",
        "http://h:", "http://h:0", "http://h:65536", "http://h:8x", "http://a:b:c"};
    for (unsigned i = 0; i < sizeof bad / sizeof *bad; i++)
        CHECK(url_http_split(&u, bad[i]) == -1);
}
static void resolve(void)
{
    const char *base = "https://example.com/a/b?old#frag";
    static const struct {
        const char *ref, *want;
    } cases[] = {
        {"../c?x", "https://example.com/c?x"},
        {"./x//.", "https://example.com/a/x//"},
        {"#next", "https://example.com/a/b?old#next"},
        {"?", "https://example.com/a/b?"},
        {"", "https://example.com/a/b?old#frag"},
        {"//other.test/a/../", "https://other.test/"},
        {"http://other.test/%2e/..", "http://other.test/"},
    };
    char out[80];
    for (unsigned i = 0; i < sizeof cases / sizeof *cases; i++) {
        CHECK(!url_resolve(out, sizeof out, base, cases[i].ref));
        CHECK_STR(out, cases[i].want);
    }
    CHECK(url_resolve(out, 10, base, "../c") == -1);
}
int main(void)
{
    split();
    resolve();
    char out[24];
    CHECK(url_query("%6eote=hello+world&note=later", "note", out, sizeof out) == out);
    CHECK_STR(out, "hello world");
    CHECK(url_query("note&%6eote=second", "note", out, sizeof out) == out && !*out);
    CHECK(url_query("no%ZZte=bad&some+key=%2B", "some key", out, sizeof out) == out &&
          !strcmp(out, "+"));
    CHECK(!url_query("noteworthy=other", "note", out, sizeof out));
    CHECK(!url_query("note=too+long", "note", out, 2) && !*out);
    CHECK(url_form_value("a=1&%62=2&b=3", 9, "b", out, sizeof out) == 1 && !strcmp(out, "2"));
    CHECK(url_form_value("a=1&b=2", 5, "b", out, sizeof out) == 1 && !*out);
    CHECK(url_form_value("a=1&b=2", 3, "b", out, sizeof out) == 0);
    CHECK(url_form_value("b=%zz", 5, "b", out, sizeof out) == -1 && !*out);
    return 0;
}
