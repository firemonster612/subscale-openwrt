/* The envelope of one line, the JSON array an upload carries, its compression and the
 * request head. */
#include "../support/check.h"
#include "logtail/logtail_internal.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include <stdio.h>
#include <string.h>
#include <zstd.h>

static struct logtail_ring ring;
static struct logtail_body body;
static uint8_t scratch[LOGTAIL_BODY_MAX + 512];

static size_t entry(char *out, size_t cap, uint64_t seq, const char *metrics, const char *line)
{
    const struct logtail_meta m = {1795435200, 500000000, 7, seq, metrics};
    size_t n = logtail_entry(out, cap - 1, &m, line, strlen(line));
    out[n] = 0; /* entries are length-delimited; the checks compare strings */
    return n;
}
static void push(const char *line)
{
    char e[LOGTAIL_ENTRY_MAX];
    size_t n = entry(e, sizeof e, 1, "", line);
    CHECK(n && !logtail_ring_push(&ring, (const uint8_t *)e, n));
}
static void check_entries(void)
{
    char out[LOGTAIL_ENTRY_MAX];
    size_t n = entry(out, sizeof out, 1, "", "hello \"world\"\t\n");
    CHECK(n == strlen(out));
    CHECK_STR(out,
              "{\"logtail\":{\"client_time\":\"2026-11-23T12:00:00.5Z\",\"proc_id\":7,"
              "\"proc_seq\":1},\"text\":\"hello \\\"world\\\"\\t\\n\"}\n");
    entry(out, sizeof out, 2, "N0cmetricS0202", "magicsock: [v1] disco: [v1] ping\n");
    CHECK(strstr(out,
                 "\"proc_seq\":2},\"metrics\":\"N0cmetricS0202\",\"v\":1,"
                 "\"text\":\"magicsock: disco: ping\\n\"}\n"));
    entry(out, sizeof out, 3, "", "only [v2] here [v1] too\n");
    CHECK(strstr(out, "\"v\":1,\"text\":\"only [v2] here too\\n\"}"));
    entry(out, sizeof out, 4, "", "<a&b>\n");
    CHECK(strstr(out, "\"text\":\"<a&b>\\n\"}")); /* json/v2: no HTML escapes */

    /* The encoder accepts a full debug-log line and rejects longer input. */
    static char line[LOGTAIL_TEXT_MAX + 2];
    memset(line, 'x', sizeof line - 1);
    CHECK(!entry(out, sizeof out, 5, "", line));
    line[LOGTAIL_TEXT_MAX] = 0;
    CHECK(entry(out, sizeof out, 5, "", line));
    CHECK(!entry(out, 64, 6, "", "this line and its metadata do not fit\n"));
}
static void check_escaped_truncation(void)
{
    char line[LOGTAIL_TEXT_MAX], out[4097], decoded[LOGTAIL_TEXT_MAX];
    memset(line, 1, sizeof line - 1);
    line[sizeof line - 1] = 0;
    size_t n = entry(out, sizeof out, 1, "", line), len;
    CHECK(n && json_valid(out, n));
    const char *value = json_value_member(out, n, "text", &len);
    CHECK(value && !json_value_string(value, len, decoded, sizeof decoded));
    size_t kept = strlen(decoded);
    CHECK(kept && kept < strlen(line) && !memcmp(decoded, line, kept));
    CHECK(n + 6 > sizeof out - 1);
}
static void check_bodies(void)
{
    push("one\n");
    push("two\n");
    logtail_body_fill(&body, &ring);
    char want[600];
    char e1[256], e2[256];
    entry(e1, sizeof e1, 1, "", "one\n");
    entry(e2, sizeof e2, 1, "", "two\n");
    fmt(want, sizeof want, "[%s,%s]", e1, e2);
    CHECK(body.len == strlen(want) && !memcmp(body.data, want, body.len) && !body.orig_len);
    logtail_body_fill(&body, &ring);
    CHECK(!body.len);

    /* Lost entries are announced first; bodies stop at 16 KiB and the rest wait. */
    ring.dropped = 3;
    for (int i = 0; i < 200; i++)
        push("a line long enough that two hundred of them overflow one upload body\n");
    size_t sent = 0, bodies = 0;
    for (logtail_body_fill(&body, &ring); body.len; logtail_body_fill(&body, &ring)) {
        CHECK(body.len <= LOGTAIL_BODY_MAX && body.data[0] == '[' &&
              body.data[body.len - 1] == ']');
        static const char notice[] = "[{\"text\":\"----------- 3 logs dropped ----------\"}\n,{";
        if (!bodies++)
            CHECK(!memcmp(body.data, notice, sizeof notice - 1));
        for (size_t i = 0; i < body.len; i++)
            sent += body.data[i] == '\n';
    }
    CHECK(bodies > 1 && sent == 201 && !ring.used && !ring.dropped);
}
static void check_compression(void)
{
    for (int i = 0; i < 100; i++)
        push("compressible compressible compressible\n");
    logtail_body_fill(&body, &ring);
    size_t json = body.len;
    uint8_t copy[LOGTAIL_BODY_MAX];
    memcpy(copy, body.data, json);
    logtail_body_compress(&body, scratch, sizeof scratch);
    CHECK(body.orig_len == json && body.len + 64 < json);
    uint8_t plain[LOGTAIL_BODY_MAX];
    CHECK(ZSTD_decompress(plain, sizeof plain, body.data, body.len) == json);
    CHECK(!memcmp(plain, copy, json));
    logtail_body_compress(&body, scratch, sizeof scratch); /* a retry sends the same bytes */
    CHECK(body.orig_len == json);

    /* 256 bytes or less, or too little saving, goes as it is. */
    struct logtail_body small = {.len = 256};
    memset(small.data, 'a', small.len);
    logtail_body_compress(&small, scratch, sizeof scratch);
    CHECK(small.len == 256 && !small.orig_len);
    struct logtail_body noise = {.len = 1000};
    uint32_t x = 2463534242u;
    for (size_t i = 0; i < noise.len; i++) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        noise.data[i] = (uint8_t)x;
    }
    logtail_body_compress(&noise, scratch, sizeof scratch);
    CHECK(noise.len == 1000 && !noise.orig_len);
}
static void check_head(void)
{
    static const char id[] = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    struct logtail_url u;
    char want[256], why[64];
    CHECK(!logtail_url_parse(&u, "http://10.99.0.1:4567", id, why, sizeof why));
    char head[1024];
    struct logtail_body b = {.len = 300, .orig_len = 1200};
    size_t n = logtail_upload_head(head, sizeof head, &u, &b);
    head[n] = 0;
    fmt(want, sizeof want,
        "POST /c/tailnode.log.tailscale.io/%s HTTP/1.1\r\nHost: 10.99.0.1:4567\r\n"
        "Content-Encoding: zstd\r\nOrig-Content-Length: 1200\r\nContent-Length: 300\r\n\r\n",
        id);
    CHECK_STR(head, want);
    b.orig_len = 0;
    n = logtail_upload_head(head, sizeof head, &u, &b);
    head[n] = 0;
    CHECK(!strstr(head, "Content-Encoding") && strstr(head, "\r\nContent-Length: 300\r\n\r\n"));
    CHECK(!strstr(head, "User-Agent"));
}
int main(void)
{
    check_entries();
    check_escaped_truncation();
    check_bodies();
    check_compression();
    check_head();
    return 0;
}
