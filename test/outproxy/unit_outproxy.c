/* Exercise proxy selection and CONNECT framing through the shared client interface. */
#define _POSIX_C_SOURCE 200809L
#include "../support/check.h"
#include "outproxy/outproxy.h"
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int write_connect(void *ctx, const uint8_t *p, size_t n)
{
    size_t *sent = ctx;
    static const char want[] = "CONNECT [2001:db8::1]:443 HTTP/1.1\r\n"
                               "Host: [2001:db8::1]:443\r\n"
                               "Proxy-Authorization: Basic dTpwOg==\r\n\r\n";
    CHECK(n == sizeof want - 1);
    CHECK(!memcmp(p, want, n));
    *sent += n;
    return 0;
}

static int read_tunnel(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    CHECK(n == 4 && !memcmp(p, "data", n));
    return 0;
}

static void test_connect(const struct outproxy *p)
{
    struct outproxy_stream *s = NULL;
    static const struct outproxy_io io = {write_connect, read_tunnel};
    size_t sent = 0;
    CHECK(!outproxy_open(&s, p, "2001:db8::1", 443, &io, &sent));
    CHECK(sent && !outproxy_ready(s));
    CHECK(!outproxy_feed(s, (const uint8_t *)"HTTP/1.1 200 Tunnel\r", 20));
    CHECK(!outproxy_ready(s));
    static const uint8_t end[] = "\nSome-Header: value\r\n\r\n";
    CHECK(!outproxy_feed(s, end, sizeof end - 1));
    CHECK(outproxy_ready(s));
    CHECK(!outproxy_feed(s, (const uint8_t *)"data", 4));
    outproxy_close(&s);
    CHECK(s == NULL);

    CHECK(!outproxy_open(&s, p, "2001:db8::1", 443, &io, &sent));
    static const uint8_t reject[] = "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n";
    CHECK(outproxy_feed(s, reject, sizeof reject - 1) != 0 && !outproxy_ready(s));
    CHECK(!strcmp(outproxy_error(s), "Proxy Authentication Required"));
    outproxy_close(&s);

    CHECK(!outproxy_open(&s, p, "2001:db8::1", 443, &io, &sent));
    static const uint8_t bad[] = "HTTP/1.1 200 Tunnel\r\nX-Bad: value\x01\r\n\r\n";
    CHECK(outproxy_feed(s, bad, sizeof bad - 1) != 0 && !outproxy_ready(s));
    outproxy_close(&s);
}

static const struct outproxy *route(const char *host, uint16_t port, enum outproxy_scheme scheme)
{
    const struct outproxy *p;
    CHECK(outproxy_select(host, port, scheme, &p) == NULL);
    return p;
}

int main(void)
{
    CHECK(!setenv("HTTP_PROXY", "other.invalid:1234", 1));
    CHECK(!setenv("http_proxy", "u:p%3A@proxy.invalid:3128", 1));
    CHECK(!setenv("HTTPS_PROXY", "https://proxy.invalid", 1));
    CHECK(!unsetenv("https_proxy"));
    CHECK(!unsetenv("REQUEST_METHOD"));
    CHECK(!setenv("NO_PROXY", "*", 1));
    CHECK(!setenv("no_proxy",
                  "  .sub.example, all.example, 192.0.2.0/24, ::/32, [2001:db8::5]:443 ", 1));
    CHECK(!route("localhost", 80, OUTPROXY_HTTP));
    CHECK(!route("127.99.0.1", 80, OUTPROXY_HTTP));
    CHECK(!route("::ffff:127.0.0.1", 80, OUTPROXY_HTTP));
    CHECK(!route("www.SUB.example", 80, OUTPROXY_HTTP));
    CHECK(!route("all.example", 80, OUTPROXY_HTTP));
    CHECK(!route("www.all.example", 80, OUTPROXY_HTTP));
    CHECK(!route("192.0.2.10", 80, OUTPROXY_HTTP));
    CHECK(!route("::abcd:0:1", 80, OUTPROXY_HTTP));
    CHECK(route("198.51.100.10", 80, OUTPROXY_HTTP));
    CHECK(route("::ffff:198.51.100.10", 80, OUTPROXY_HTTP));
    CHECK(!route("2001:db8::5", 443, OUTPROXY_HTTPS));
    const struct outproxy *p = route("sub.example", 80, OUTPROXY_HTTP);
    CHECK(p && !strcmp(p->host, "proxy.invalid") && p->port == 3128 && !p->https);
    CHECK(!strcmp(p->auth, "Basic dTpwOg=="));
    p = route("2001:db8::5", 444, OUTPROXY_HTTPS);
    CHECK(p && p->https && p->port == 443);
    test_connect(route("unexcluded.example", 80, OUTPROXY_HTTP));
    return 0;
}
