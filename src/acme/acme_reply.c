/* Read the values an ACME order needs out of a CA's JSON reply. */
#include "acme/acme_reply.h"
#include "base/gotime.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include <stdint.h>
#include <string.h>

int acme_reply_string(const char *body, size_t len, const char *name, char *out, size_t cap)
{
    *out = 0;
    const char *v = json_value_member(body, len, name, &len);
    return v && json_value_string(v, len, out, cap) >= 0 ? 0 : -1;
}
static int text_token(void *ctx, enum json_tok t, const char *s, size_t n, int cut)
{
    (void)t;
    (void)s;
    (void)cut;
    *(size_t *)ctx = n;
    return 0;
}
void acme_reply_text(const char *body, size_t len, const char *name, char *out, size_t cap)
{
    size_t n = 0;
    struct json_parser p;
    const char *v = json_value_member(body, len, name, &len);
    json_init(&p, out, cap - 1, text_token, &n);
    if (!v || *v != '"' || json_feed(&p, (const uint8_t *)v, len) < 0 ||
        json_feed(&p, NULL, 0) != JSON_DONE)
        n = 0;
    out[n] = 0;
}
int acme_reply_time(const char *object, size_t len, const char *name, int64_t *out)
{
    char value[64];
    struct gotime t;
    if (acme_reply_string(object, len, name, value, sizeof value) ||
        gotime_parse(&t, value, strlen(value)))
        return -1;
    *out = t.sec - GO_UNIX_OFFSET;
    return 0;
}
