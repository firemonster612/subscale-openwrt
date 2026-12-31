/* Go 1.27 defaults: all enabled groups, first hybrid plus its ECDH fallback share. */
#include "../support/check.h"
#include "proto/tls.h"
#include <openssl/opensslv.h>
#include <stdint.h>
#include <string.h>

static uint8_t hello[4096], buffer[TLS_BUFFER_SIZE];
static size_t hello_len;
static int capture(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    CHECK(n <= sizeof hello - hello_len);
    memcpy(hello + hello_len, p, n);
    hello_len += n;
    return 0;
}
static unsigned u16(const uint8_t *p)
{
    return (unsigned)p[0] << 8 | p[1];
}
static void client_hello(void)
{
    struct tls_conn conn;
    struct tls_options options = {.server_name = "localhost", .verify.mode = X509_INSECURE};
    struct tls_callbacks cb = {.write = capture};
    CHECK(tls_init(&conn, &options, &cb, NULL, buffer, sizeof buffer) == 0);
    CHECK(hello_len > 44 && hello[0] == 22 && hello[5] == 1);
    size_t pos = 44 + hello[43];
    pos += 2 + u16(hello + pos);
    pos += 1 + hello[pos];
    size_t end = pos + 2 + u16(hello + pos);
    pos += 2;
    CHECK(end == hello_len);
    unsigned groups_seen = 0, shares_seen = 0;
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    static const unsigned groups[] = {4588, 4587, 4589, 29, 23, 24, 25};
    static const unsigned shares[] = {4588, 29};
#else
    static const unsigned groups[] = {29, 23, 24, 25};
    static const unsigned shares[] = {29};
#endif
    while (pos < end) {
        unsigned type = u16(hello + pos), n = u16(hello + pos + 2);
        pos += 4;
        CHECK(n <= end - pos);
        if (type == 10) {
            CHECK(n == 2 + sizeof groups / sizeof groups[0] * 2);
            for (unsigned i = 0; i < sizeof groups / sizeof groups[0]; i++)
                CHECK(u16(hello + pos + 2 + i * 2) == groups[i]);
            groups_seen++;
        }
        if (type == 51) {
            unsigned i = 0;
            for (size_t at = pos + 2; at < pos + n; i++) {
                CHECK(i < sizeof shares / sizeof shares[0]);
                CHECK(u16(hello + at) == shares[i]);
                at += 4 + u16(hello + at + 2);
            }
            CHECK(i == sizeof shares / sizeof shares[0]);
            shares_seen++;
        }
        pos += n;
    }
    CHECK(groups_seen == 1 && shares_seen == 1);
    tls_destroy(&conn);
}
int main(void)
{
    client_hello();
    return 0;
}
