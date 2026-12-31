#define _POSIX_C_SOURCE 200809L
/* cprobe: answers harness/oracle/fuzz.go oracle requests with our C code.
 * One JSON request per stdin line, one JSON reply per stdout line. */
#include "base/fmt.h"
#include "base/hex.h"
#include "probe.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_FIELDS 16

struct probe_req {
    int n;
    char name[MAX_FIELDS][32];
    uint8_t *val[MAX_FIELDS];
    size_t len[MAX_FIELDS];
};

static int replied;

const uint8_t *probe_field(const struct probe_req *r, const char *name, size_t *len)
{
    for (int i = 0; i < r->n; i++)
        if (strcmp(r->name[i], name) == 0) {
            *len = r->len[i];
            return r->val[i];
        }
    *len = 0;
    return NULL;
}

const uint8_t *probe_fixed(const struct probe_req *r, const char *name, size_t want)
{
    size_t n;
    const uint8_t *p = probe_field(r, name, &n);
    return n == want ? p : NULL;
}

const char *probe_text(const struct probe_req *r, const char *name, char *out, size_t cap)
{
    size_t n;
    const uint8_t *p = probe_field(r, name, &n);
    if (!p || n >= cap || memchr(p, 0, n))
        return NULL;
    memcpy(out, p, n);
    out[n] = 0;
    return out;
}

void probe_hex(const uint8_t *p, size_t n)
{
    enum {
        HEX_CHUNK = 128
    };
    fd_printf(1, "{\"hex\":\"");
    char text[2 * HEX_CHUNK + 1];
    while (n) {
        size_t count = n < HEX_CHUNK ? n : HEX_CHUNK;
        hex_encode(text, p, count);
        fd_printf(1, "%s", text);
        p += count;
        n -= count;
    }
    fd_printf(1, "\"}\n");
    replied = 1;
}

void probe_err(const char *msg)
{
    fd_printf(1, "{\"err\":\"%s\"}\n", msg);
    replied = 1;
}

void probe_echo(const struct probe_req *r)
{
    size_t n;
    const uint8_t *p = probe_field(r, "hex", &n);
    probe_hex(p ? p : (const uint8_t *)"", n);
}

static const struct {
    const char *name;
    void (*fn)(const struct probe_req *);
} ops[] = {
#define OP(name) {#name, probe_##name},
#include "probe_ops.def"
#undef OP
};

/* Reads a JSON string starting at the opening quote. No escapes are needed:
 * every value is an op name or hex. Returns the char after the closing quote. */
static char *string(char *p, char **start, size_t *n)
{
    if (*p++ != '"')
        return NULL;
    *start = p;
    while (*p && *p != '"' && *p != '\\')
        p++;
    if (*p != '"')
        return NULL;
    *n = (size_t)(p - *start);
    return p + 1;
}

static int parse(char *p, struct probe_req *r, char **op)
{
    r->n = 0;
    *op = NULL;
    while (*p == ' ')
        p++;
    if (*p++ != '{')
        return -1;
    while (*p == ' ')
        p++;
    if (*p == '}')
        return -1;
    for (;;) {
        char *k, *v;
        size_t kn, vn;
        while (*p == ' ')
            p++;
        if (!(p = string(p, &k, &kn)))
            return -1;
        while (*p == ' ')
            p++;
        if (*p++ != ':')
            return -1;
        while (*p == ' ')
            p++;
        if (!(p = string(p, &v, &vn)))
            return -1;
        k[kn] = 0;
        if (strcmp(k, "op") == 0) {
            v[vn] = 0;
            *op = v;
        } else {
            if (r->n == MAX_FIELDS || kn >= sizeof r->name[0] || vn % 2)
                return -1;
            uint8_t *b = malloc(vn / 2 + 1);
            if (hex_decode(b, v, vn)) {
                free(b);
                return -1;
            }
            memcpy(r->name[r->n], k, kn + 1);
            r->val[r->n] = b;
            r->len[r->n++] = vn / 2;
        }
        while (*p == ' ')
            p++;
        if (*p == '}')
            break;
        if (*p++ != ',')
            return -1;
    }
    return *op ? 0 : -1;
}

int main(void)
{
    char *line = NULL;
    size_t cap = 0;
    struct probe_req r;
    while (getline(&line, &cap, stdin) > 0) {
        char *op;
        line[strcspn(line, "\r\n")] = 0;
        replied = 0;
        if (parse(line, &r, &op) < 0) {
            probe_err("bad request");
        } else {
            size_t i = 0;
            while (i < sizeof ops / sizeof ops[0] && strcmp(ops[i].name, op) != 0)
                i++;
            if (i == sizeof ops / sizeof ops[0])
                probe_err("unknown op");
            else
                ops[i].fn(&r);
            if (!replied)
                probe_err("op gave no reply");
        }
        for (int i = 0; i < r.n; i++)
            free(r.val[i]);
        r.n = 0;
    }
    free(line);
    return 0;
}
