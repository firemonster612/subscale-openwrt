/* Stream Go-style sorted directory listings with fixed getdents and name buffers. Each piece
 * reads the directory once and renders the batch of names that sort first after the last
 * row sent, so N short names take about N / SERVE_DIR_BATCH passes, not N. */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "base/fs.h"
#include "base/html.h"
#include "base/stream.h"
#include "serve/serve_file_internal.h"
#include "serve/serve_http_internal.h"
#include <dirent.h> // IWYU pragma: keep -- DT_* constants.
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

static const char serve_dir_prefix[] =
    "<!doctype html>\n<meta name=\"viewport\" content=\"width=device-width\">\n<pre>\n";
struct serve_dirent {
    uint64_t ino;
    int64_t offset;
    uint16_t length;
    uint8_t type;
    char name[];
};
static union {
    uint64_t align;
    uint8_t data[STREAM_BUFFER_SIZE];
} serve_dir_entries;
enum {
    SERVE_DIR_NAME = sizeof((struct serve_http_conn *)0)->file.name,
    /* The longest row: every byte of the longest name escaped, "./" and a directory's '/'. */
    SERVE_DIR_ROW_MAX = sizeof "<a href=\"./\"></a>\n" + 2 + (SERVE_DIR_NAME - 1) * (size_t)(3 + 5),
    /* What a piece keeps free after its rows: "</pre>\n" and the chunk framing. */
    SERVE_DIR_TAIL = 32,
    /* Names one pass keeps, and the bytes of their records. */
    SERVE_DIR_BATCH = 128,
    SERVE_DIR_BATCH_BYTES = 2048
};
_Static_assert(SERVE_DIR_ROW_MAX + SERVE_DIR_TAIL <= SERVE_HEAD_MAX, "a piece holds a row");
_Static_assert(SERVE_DIR_BATCH_BYTES >= 1 + SERVE_DIR_NAME, "a batch holds the longest name");
/* The names one pass found that sort first after the last row sent, sorted. Each record is
 * the entry's is-directory byte, then its name. more: a later name was left out. */
static struct serve_dir_batch {
    uint16_t used, count, sorted[SERVE_DIR_BATCH];
    uint8_t more;
    char records[SERVE_DIR_BATCH_BYTES];
} serve_dir_batch;
int serve_file_entry_is_dir(int dir, const char *name, unsigned type)
{
    if (type != DT_UNKNOWN)
        return type == DT_DIR;
    struct stat st;
    if (fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW))
        return -1;
    return S_ISDIR(st.st_mode);
}
static size_t path_escape(char *out, const char *name)
{
    size_t n = 0;
    if (strchr(name, ':'))
        n = fmt(out, SERVE_DIR_ROW_MAX, "./");
    for (const unsigned char *p = (const unsigned char *)name; *p; p++) {
        unsigned c = *p;
        if (serve_path_plain(*p))
            out[n++] = (char)c;
        else
            n += fmt(out + n, SERVE_DIR_ROW_MAX - n, "%%%02X", c);
    }
    out[n] = 0;
    return n;
}
static size_t html_escape(char *out, const char *name)
{
    size_t n = 0;
    for (const unsigned char *p = (const unsigned char *)name; *p; p++) {
        unsigned c = *p;
        const char *s = html_entity(*p);
        if (s) {
            memcpy(out + n, s, strlen(s));
            n += strlen(s);
        } else
            out[n++] = (char)c;
    }
    out[n] = 0;
    return n;
}
/* Render name's row in out, which holds SERVE_DIR_ROW_MAX bytes. */
static size_t row(char *out, const char *name, int is_dir)
{
    size_t n = fmt(out, SERVE_DIR_ROW_MAX, "<a href=\"");
    n += path_escape(out + n, name);
    if (is_dir)
        out[n++] = '/';
    n += fmt(out + n, SERVE_DIR_ROW_MAX - n, "\">");
    n += html_escape(out + n, name);
    if (is_dir)
        out[n++] = '/';
    n += fmt(out + n, SERVE_DIR_ROW_MAX - n, "</a>\n");
    return n;
}
/* Pass each entry of c's open directory but "." and ".." to visit, with its getdents type,
 * until visit fails: 0, or -1 on a malformed record, a too-long name or visit's failure. */
static int each_entry(struct serve_http_conn *c,
                      int (*visit)(struct serve_http_conn *c, const char *name, unsigned type,
                                   void *ctx),
                      void *ctx)
{
    if (lseek(c->file.fd, 0, FS_SEEK_SET) < 0)
        return -1;
    for (;;) {
        ssize_t n = syscall(SYS_getdents64, c->file.fd, serve_dir_entries.data,
                            sizeof serve_dir_entries.data);
        if (n <= 0)
            return n < 0 ? -1 : 0;
        size_t at = 0;
        while (at < (size_t)n) {
            const struct serve_dirent *e = (const void *)(serve_dir_entries.data + at);
            size_t base = offsetof(struct serve_dirent, name);
            if ((size_t)n - at <= base || e->length <= base || e->length > (size_t)n - at ||
                !memchr(e->name, 0, e->length - base) || strlen(e->name) >= sizeof c->file.name)
                return -1;
            at += e->length;
            if (strcmp(e->name, ".") != 0 && strcmp(e->name, "..") != 0 &&
                visit(c, e->name, e->type, ctx))
                return -1;
        }
    }
}
/* A listing being measured: its length so far, and where each row is rendered to count it. */
struct serve_dir_total {
    uint64_t length;
    char *row;
};
static int add_row_length(struct serve_http_conn *c, const char *name, unsigned type, void *ctx)
{
    struct serve_dir_total *total = ctx;
    int is_dir = serve_file_entry_is_dir(c->file.fd, name, type);
    if (is_dir < 0)
        return errno == ENOENT ? 0 : -1; /* a vanished entry is skipped */
    total->length += row(total->row, name, is_dir);
    return 0;
}
/* Add a row's length for each entry to total->length. */
static int scan_total(struct serve_http_conn *c, struct serve_dir_total *total)
{
    return each_entry(c, add_row_length, total);
}
static const char *batch_name(const struct serve_dir_batch *b, unsigned i)
{
    return b->records + b->sorted[i] + 1;
}
static int batch_full(const struct serve_dir_batch *b, size_t record)
{
    return b->count == SERVE_DIR_BATCH || sizeof b->records - b->used < record;
}
/* Drop the batch's last name, closing its gap in records. */
static void drop_last(struct serve_dir_batch *b)
{
    uint16_t at = b->sorted[--b->count];
    size_t len = strlen(b->records + at + 1) + 2;
    memmove(b->records + at, b->records + at + len, b->used - at - len);
    b->used = (uint16_t)(b->used - len);
    for (unsigned i = 0; i < b->count; i++)
        if (b->sorted[i] > at)
            b->sorted[i] = (uint16_t)(b->sorted[i] - len);
    b->more = 1;
}
/* Keep name when it sorts after the last row sent, dropping later names for room. The
 * batch stays the first names after the cursor of those the pass has read. */
static int keep_name(struct serve_http_conn *c, const char *name, unsigned type, void *ctx)
{
    struct serve_dir_batch *b = ctx;
    size_t record = strlen(name) + 2;
    if (strcmp(name, c->file.name) <= 0)
        return 0;
    if (batch_full(b, record) && strcmp(name, batch_name(b, b->count - 1)) > 0) {
        b->more = 1;
        return 0;
    }
    int is_dir = serve_file_entry_is_dir(c->file.fd, name, type);
    if (is_dir < 0)
        return errno == ENOENT ? 0 : -1; /* a vanished entry is skipped */
    while (b->count && batch_full(b, record) && strcmp(name, batch_name(b, b->count - 1)) < 0)
        drop_last(b);
    if (batch_full(b, record)) {
        b->more = 1;
        return 0;
    }
    uint16_t at = b->used;
    b->records[at] = (char)is_dir;
    memcpy(b->records + at + 1, name, record - 1);
    b->used = (uint16_t)(b->used + record);
    unsigned i = b->count++;
    for (; i && strcmp(batch_name(b, i - 1), name) > 0; i--)
        b->sorted[i] = b->sorted[i - 1];
    b->sorted[i] = at;
    return 0;
}
/* Render in c->head the rows after the last one sent that fit, and "</pre>" after the last
 * row: 1 when rows remain, 0 at the end, -1 on error. */
static int scan_rows(struct serve_http_conn *c)
{
    struct serve_dir_batch *b = &serve_dir_batch;
    b->used = b->count = b->more = 0;
    if (each_entry(c, keep_name, b))
        return -1;
    size_t used = 0;
    unsigned i = 0;
    for (; i < b->count && sizeof c->head - used >= SERVE_DIR_ROW_MAX + SERVE_DIR_TAIL; i++)
        used += row(c->head + used, batch_name(b, i), b->records[b->sorted[i]]);
    if (i)
        fmt_copy(c->file.name, sizeof c->file.name, batch_name(b, i - 1));
    int more = i < b->count || b->more;
    if (!more)
        used += fmt(c->head + used, sizeof c->head - used, "</pre>\n");
    c->exchange.head_used = used;
    return more;
}
enum serve_dir_listing serve_file_directory(struct serve_http_conn *c,
                                            struct serve_scratch *scratch)
{
    struct serve_dir_total total = {sizeof serve_dir_prefix - 1 + sizeof "</pre>\n" - 1,
                                    scratch->line};
    if (scan_total(c, &total))
        return SERVE_DIR_FAILED;
    c->file.body = SERVE_FILE_LISTING;
    c->file.listing = SERVE_LISTING_PREFIX;
    c->file.name[0] = 0;
    c->file.left = total.length;
    if (total.length > STREAM_BUFFER_SIZE)
        return SERVE_DIR_STREAMED;

    /* Advertise only bytes already rendered. If the listing grew, stream it. */
    size_t used = 0;
    while (c->file.listing != SERVE_LISTING_DONE) {
        if (serve_file_dir_next(c) == SERVE_PIECE_FAILED)
            return SERVE_DIR_FAILED;
        if (c->exchange.head_used > STREAM_BUFFER_SIZE - used) {
            c->file.listing = SERVE_LISTING_PREFIX;
            c->file.name[0] = 0;
            return SERVE_DIR_STREAMED;
        }
        memcpy(scratch->line + used, c->head, c->exchange.head_used);
        used += c->exchange.head_used;
    }
    c->file.left = used;
    return SERVE_DIR_WHOLE;
}
enum serve_piece serve_file_dir_next(struct serve_http_conn *c)
{
    if (c->file.listing == SERVE_LISTING_DONE) {
        serve_file_close(c);
        return SERVE_PIECE_END;
    }
    if (c->file.listing == SERVE_LISTING_PREFIX) {
        memcpy(c->head, serve_dir_prefix, sizeof serve_dir_prefix - 1);
        c->exchange.head_used = sizeof serve_dir_prefix - 1;
        c->file.listing = SERVE_LISTING_ROWS;
    } else {
        int more = scan_rows(c);
        if (more < 0)
            return SERVE_PIECE_FAILED;
        if (!more)
            c->file.listing = SERVE_LISTING_DONE;
    }
    c->exchange.head_sent = 0;
    return SERVE_PIECE_READY;
}
