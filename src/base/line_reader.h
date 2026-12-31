/* Line-at-a-time reading of small configuration files (resolv.conf, hosts), a chunk per read. */
#ifndef SUBSCALE_LINE_READER_H
#define SUBSCALE_LINE_READER_H

enum {
    LINE_READER_LINE_MAX = 2048 /* bytes of a line, NUL included */
};
/* Zero-initialize with the open file's fd; the caller closes it. */
struct line_reader {
    int fd;
    unsigned pos, len;
    char chunk[512];
};
/* The next line into line, without its newline and cut at the first '#'. A line too long
 * for line comes back empty, so its suffix is never read as a line of its own. Returns 1 for
 * a line, 0 at end of file or on a read error. */
int line_reader_next(struct line_reader *r, char line[LINE_READER_LINE_MAX]);
/* strtok_r over the spaces, tabs and CRs that separate a line's fields. */
char *line_reader_field(char *s, char **save);
#endif
