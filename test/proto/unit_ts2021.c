/* Upstream controlbase transcripts and record checks. */
#include "../support/check.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "proto/ts2021.h"
#include <string.h>

static const char *init_hex =
    "009401006064b101b1d0be5a8704bd078f9895001fc03e8e9f9522f188dd128d9846d484668"
    "22e8514e6389169bdfd10afecae5bded9cda3f0157ac1d03cd3620b3bb73a86df26690e1ae4"
    "d7afebdcf01ede4c7cace41b818fe98045a080a5374a8feac6d3";
static const char *response_hex =
    "020030244fe3b963e899dd295baffce248d3530f3a9a7479ba063002680ebfe7adad496"
    "1c3c82d23f4fcbfb7516a8a440582f8";
static const char *client_hex[] = {"0400161a040860bbec883c347c98ab72ac0c496212bcf7b6ff",
                                   "0400169d42627d20500425d982139f85eef0594eb7d25923a3"};
static const char *server_hex[] = {"040016164bded82634536751e054e840d66a2c359e62dc7b91",
                                   "040016601454bbe197a6ffd76cf5eebf647a749fd55dfea645"};

struct sink {
    uint8_t data[9000];
    size_t n;
    unsigned calls;
};
static int collect(void *ctx, const uint8_t *p, size_t n)
{
    struct sink *s = ctx;
    CHECK(s->n + n <= sizeof s->data);
    memcpy(s->data + s->n, p, n);
    s->n += n;
    s->calls++;
    return 0;
}
static size_t unhex(uint8_t *out, const char *s)
{
    size_t n = strlen(s) / 2;
    CHECK(hex_decode(out, s, 2 * n) == 0);
    return n;
}
static void equal_hex(const uint8_t *p, size_t n, const char *s)
{
    uint8_t want[101];
    CHECK(unhex(want, s) == n);
    CHECK(!memcmp(p, want, n));
}
static void handshake(struct ts2021 *s)
{
    struct machine_private machine, ephemeral;
    struct machine_public server;
    uint8_t init[101], response[51];
    for (unsigned i = 0; i < 32; i++) {
        machine.b[i] = i + 1;
        server.b[i] = i + 33;
        ephemeral.b[i] = i + 65;
    }
    crypto_x25519_base(server.b, server.b);
    CHECK(ts2021_init(s, &machine, &server, &ephemeral, 148, init) == 0);
    equal_hex(init, sizeof init, init_hex);
    unhex(response, response_hex);
    for (unsigned i = 0; i < sizeof response; i++)
        CHECK(ts2021_feed(s, response + i, 1, collect, 0) == 0);
    CHECK(s->ready);
}
static int reject(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    (void)p;
    (void)n;
    return -1;
}
static void test_records(void)
{
    static struct ts2021 s;
    static uint8_t scratch[4096], msg[4078];
    struct sink out = {0};
    handshake(&s);
    CHECK(ts2021_write(&s, msg, sizeof msg, scratch, collect, &out) == 0);
    CHECK(out.n == 4116 && out.calls == 2 && out.data[0] == 4 && out.data[1] == 15 &&
          out.data[2] == 253 && out.data[4096] == 4 && out.data[4098] == 17);
    uint8_t record[25];
    unhex(record, server_hex[0]);
    record[24] ^= 1;
    CHECK(ts2021_feed(&s, record, sizeof record, collect, &out) == -1);
    CHECK(ts2021_write(&s, msg, 1, scratch, collect, &out) == 0);
    record[24] ^= 1;
    CHECK(ts2021_feed(&s, record, sizeof record, collect, &out) == -1);
    handshake(&s);
    const uint8_t oversized[] = {4, 15, 254};
    CHECK(ts2021_feed(&s, oversized, sizeof oversized, collect, &out) == -1);
    handshake(&s);
    s.u.keys.txnonce = UINT64_MAX;
    CHECK(ts2021_write(&s, msg, 1, scratch, collect, &out) == -1);
    CHECK(ts2021_write(&s, msg, 1, scratch, collect, &out) == -1);
    handshake(&s);
    CHECK(ts2021_write(&s, msg, 1, scratch, reject, 0) == -1);
    CHECK(ts2021_write(&s, msg, 1, scratch, collect, &out) == -1);
    handshake(&s);
    s.u.keys.rxnonce = UINT64_MAX;
    CHECK(ts2021_feed(&s, record, sizeof record, collect, &out) == -1);
    const struct machine_private priv = {{1}};
    const struct machine_public zero = {{0}};
    uint8_t init[101];
    CHECK(ts2021_init(&s, &priv, &zero, &priv, 148, init) == -1);
}
int main(void)
{
    static struct ts2021 s;
    static uint8_t scratch[TS2021_MAX_MESSAGE];
    struct sink out = {0};
    handshake(&s);
    CHECK(ts2021_write(&s, 0, 0, scratch, collect, &out) == 0 && !out.calls);
    for (unsigned i = 0; i < 2; i++) {
        out.n = 0;
        CHECK(ts2021_write(&s, (const uint8_t *)"client", 6, scratch, collect, &out) == 0);
        equal_hex(out.data, out.n, client_hex[i]);
        uint8_t record[25];
        size_t n = unhex(record, server_hex[i]);
        out.n = 0;
        for (size_t j = 0; j < n; j++)
            CHECK(ts2021_feed(&s, record + j, 1, collect, &out) == 0);
        CHECK(out.n == 6 && !memcmp(out.data, "server", 6));
    }
    test_records();
    fd_printf(1, "size struct ts2021: %zu bytes\n", sizeof(struct ts2021));
    return 0;
}
