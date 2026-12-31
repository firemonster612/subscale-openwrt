/* Differential HPACK decoder entry point; a request owns one table sequence. */
#include "base/bytes.h"
#include "probe.h"
#include "proto/hpack.h"
#include <string.h>

struct output {
    uint8_t bytes[131072];
    size_t n;
};

static int header(void *ctx, const char *name, size_t nl, const char *val, size_t vl)
{
    struct output *out = ctx;
    if (nl + vl + 2 > sizeof out->bytes - out->n)
        return -1;
    memcpy(out->bytes + out->n, name, nl);
    out->n += nl;
    out->bytes[out->n++] = 0;
    memcpy(out->bytes + out->n, val, vl);
    out->n += vl;
    out->bytes[out->n++] = '\n';
    return 0;
}

void probe_hpack_decode(const struct probe_req *r)
{
    size_t n, ln;
    const uint8_t *p = probe_field(r, "hex", &n), *lens = probe_field(r, "lens", &ln);
    static uint8_t table[4096], scratch[131072];
    static struct output out;
    const struct hpack_buf buf = {.p = scratch, .cap = sizeof scratch};
    struct hpack h;
    hpack_init(&h, table, sizeof table);
    out.n = 0;
    if (!p || !lens || ln % 4)
        goto invalid;
    for (size_t i = 0; i < ln; i += 4) {
        uint32_t len = be32(lens + i);
        if (len > n || hpack_decode(&h, p, len, &buf, header, &out))
            goto invalid;
        if (sizeof out.bytes - out.n < 3)
            goto invalid;
        memcpy(out.bytes + out.n, "--\n", 3);
        out.n += 3;
        p += len;
        n -= len;
    }
    if (n)
        goto invalid;
    probe_hex(out.bytes, out.n);
    return;
invalid:
    probe_err("invalid");
}
