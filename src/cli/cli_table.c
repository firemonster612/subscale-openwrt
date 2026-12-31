/* Print tables as Go's text/tabwriter does. */
#include "cli/cli_table.h"
#include "base/lit.h"
#include "cli/cli_out.h"
#include <string.h>

struct table_out {
    size_t len;
    char buf[4096];
};
static void table_put(struct table_out *o, const char *s, size_t n)
{
    if (n > sizeof o->buf - o->len) {
        cli_out(o->buf, o->len);
        o->len = 0;
    }
    if (n > sizeof o->buf) {
        cli_out(s, n);
        return;
    }
    memcpy(o->buf + o->len, s, n);
    o->len += n;
}
static void table_pad(struct table_out *o, size_t n)
{
    static const char spaces[] = "                                ";
    for (size_t step; n; n -= step) {
        step = n < sizeof spaces - 1 ? n : sizeof spaces - 1;
        table_put(o, spaces, step);
    }
}
/* text/tabwriter measures UTF-8 code points, not encoded bytes. */
static size_t text_width(const char *s)
{
    size_t n = 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++)
        n += (*p & 0xc0) != 0x80;
    return n;
}
void cli_table(const struct cli_table *t)
{
    size_t width[CLI_TABLE_COLUMNS];
    const char *cells[CLI_TABLE_COLUMNS];
    for (unsigned c = 0; c < t->aligned; c++)
        width[c] = t->minwidth;
    for (size_t r = 0; t->row(t->ctx, r, cells); r++)
        for (unsigned c = 0; c < t->aligned; c++)
            if (text_width(cells[c]) + t->padding > width[c])
                width[c] = text_width(cells[c]) + t->padding;
    struct table_out o;
    o.len = 0;
    for (size_t r = 0; t->row(t->ctx, r, cells); r++) {
        for (unsigned c = 0; c < t->columns; c++) {
            table_put(&o, cells[c], strlen(cells[c]));
            if (c < t->aligned)
                table_pad(&o, width[c] - text_width(cells[c]));
        }
        table_put(&o, LIT("\n"));
    }
    cli_out(o.buf, o.len);
}
