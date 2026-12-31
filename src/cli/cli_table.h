/* Tables printed as Go's text/tabwriter prints them. */
#ifndef SUBSCALE_CLI_TABLE_H
#define SUBSCALE_CLI_TABLE_H
#include <stddef.h>

/* A text/tabwriter table. Each row's first `aligned` cells end in a tab and are padded to
 * their column's widest cell plus padding, and to at least minwidth, counting UTF-8 code
 * points; the cells after them print as they are. */
enum {
    CLI_TABLE_COLUMNS = 5
};
struct cli_table {
    unsigned columns, aligned, minwidth, padding;
    /* Points cells at row r's text, or returns 0 after the last row. cli_table walks the
     * rows twice, each time from row 0 in order; cells stay valid until the next call. */
    int (*row)(void *ctx, size_t r, const char *cells[CLI_TABLE_COLUMNS]);
    void *ctx;
};
void cli_table(const struct cli_table *t);
#endif
