/* JSON oracle adapter: fixed probe-only buffers stay outside the daemon. */
#include "base/hex.h"
#include "base/hujson.h"
#include "probe.h"
#include "proto/json.h"
#include "proto/json_write.h"
#include <string.h>

static char scratch[65536], output[262144];
struct tokens {
    size_t len;
};
static int token(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    static const char names[] = {'O', 'o', 'A', 'a', 'K', 'S', 'N', 'T', 'F', 'Z'};
    struct tokens *out = ctx;
    int hex = t == JSON_KEY || t == JSON_STR;
    size_t size = hex ? n * 2 : t == JSON_NUM ? n : 0;
    if (truncated || size + 2 > sizeof output - out->len)
        return 1;
    output[out->len++] = names[t];
    if (hex)
        hex_encode(output + out->len, (const uint8_t *)s, n);
    else if (size)
        memcpy(output + out->len, s, size);
    out->len += size;
    output[out->len++] = '\n';
    return 0;
}

void probe_json_tokens(const struct probe_req *r)
{
    size_t n, split_n;
    const uint8_t *text = probe_field(r, "hex", &n);
    const uint8_t *split = probe_field(r, "split", &split_n);
    if (!text || !split || split_n != 1 || !split[0]) {
        probe_err("invalid");
        return;
    }
    struct json_parser p;
    struct tokens out = {0};
    json_init(&p, scratch, sizeof scratch, token, &out);
    for (size_t i = 0; i < n; i += split[0]) {
        size_t count = n - i;
        if (count > split[0])
            count = split[0];
        if (json_feed(&p, text + i, count) < 0) {
            probe_err("invalid");
            return;
        }
    }
    if (json_feed(&p, NULL, 0) != JSON_DONE) {
        probe_err("invalid");
        return;
    }
    probe_hex((const uint8_t *)output, out.len);
}

void probe_json_string(const struct probe_req *r)
{
    size_t n;
    const uint8_t *text = probe_field(r, "hex", &n);
    struct json_w w;
    json_w_init(&w, output, sizeof output);
    json_str(&w, (const char *)text, n);
    if (w.overflow)
        probe_err("invalid");
    else
        probe_hex((const uint8_t *)output, w.len);
}

static int any_token(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    (void)ctx;
    (void)t;
    (void)s;
    (void)n;
    (void)truncated;
    return 0;
}
/* The standardized text when it is then valid JSON, as the config readers take it. */
void probe_hujson(const struct probe_req *r)
{
    size_t n;
    const uint8_t *text = probe_field(r, "hex", &n);
    if (!text || n > sizeof output) {
        probe_err("invalid");
        return;
    }
    memcpy(output, text, n);
    struct json_parser p;
    json_init(&p, scratch, sizeof scratch, any_token, NULL);
    if (hujson_standardize(output, n) || json_feed(&p, (const uint8_t *)output, n) < 0 ||
        json_feed(&p, NULL, 0) != JSON_DONE) {
        probe_err("invalid");
        return;
    }
    probe_hex((const uint8_t *)output, n);
}
