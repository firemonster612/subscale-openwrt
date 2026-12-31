/* Reads a file a chunk at a time, not one read(2) per byte, and splits it into lines. */
#define _POSIX_C_SOURCE 200809L
#include "base/line_reader.h"
#include <errno.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

/* 1 with the next byte, 0 at end of file, -1 on a read error. */
static int next_char(struct line_reader *r, char *c)
{
    if (r->pos == r->len) {
        ssize_t got;
        while ((got = read(r->fd, r->chunk, sizeof r->chunk)) < 0 && errno == EINTR) {
        }
        if (got <= 0)
            return got < 0 ? -1 : 0;
        r->pos = 0;
        r->len = (unsigned)got;
    }
    *c = r->chunk[r->pos++];
    return 1;
}
int line_reader_next(struct line_reader *r, char line[LINE_READER_LINE_MAX])
{
    unsigned n = 0;
    char c;
    int more;
    while ((more = next_char(r, &c)) > 0 && c != '\n') {
        if (!c)
            n = LINE_READER_LINE_MAX; /* discard the entire malformed line */
        if (n < LINE_READER_LINE_MAX - 1)
            line[n] = c;
        if (n < LINE_READER_LINE_MAX)
            n++;
    }
    if (more < 0)
        return 0;
    line[n < LINE_READER_LINE_MAX ? n : 0] = 0;
    char *comment = strchr(line, '#');
    if (comment)
        *comment = 0;
    return more || n;
}
char *line_reader_field(char *s, char **save)
{
    return strtok_r(s, " \t\r", save);
}
