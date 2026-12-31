/* Look up host MIME databases with fixed line storage, as Go's Unix mime package does. */
#define _POSIX_C_SOURCE 200809L
#include "base/fmt.h"
#include "base/lit.h"
#include "httpfile/httpfile.h"
#include "httpfile/httpfile_internal.h"
#include <fcntl.h>
#include <stddef.h>
#include <string.h>
#include <strings.h>
#include <sys/types.h>
#include <unistd.h>

static void type(const char *value, char result[HTTPFILE_TYPE_MAX])
{
    fmt(result, HTTPFILE_TYPE_MAX, "%s%s", value,
        !strncmp(value, LIT("text/")) && !strstr(value, "charset=") ? "; charset=utf-8" : "");
}
/* A line of a shared-mime-info globs2 file: "weight:type:*.ext". */
static void glob_line(char *text, const char *extension, unsigned *matched, char *result)
{
    char *mime = strchr(text, ':'), *glob = mime ? strchr(mime + 1, ':') : NULL;
    if (!glob || glob[1] != '*' || glob[2] != '.')
        return;
    *glob++ = 0;
    char *end = strchr(glob, ':');
    if (end)
        *end = 0;
    if (strpbrk(glob + 1, "?*["))
        return;
    unsigned exact = !strcmp(glob + 1, extension) ? 2 : 1;
    if (strcasecmp(glob + 1, extension) == 0 && *matched < exact) {
        type(mime + 1, result);
        *matched = exact;
    }
}
/* A line of a mime.types file: a type, then its extensions. */
static void types_line(char *text, const char *extension, unsigned *matched, char *result)
{
    text += strspn(text, " \t");
    char *mime = text;
    text += strcspn(text, " \t\r");
    if (!*text)
        return;
    *text++ = 0;
    while (*text) {
        text += strspn(text, " \t\r");
        if (!*text || *text == '#')
            break;
        char *ext = text;
        text += strcspn(text, " \t\r");
        if (*text)
            *text++ = 0;
        unsigned exact = !strcmp(ext, extension + 1) ? 2 : 1;
        if (strcasecmp(ext, extension + 1) == 0 && *matched <= exact) {
            type(mime, result);
            *matched = exact;
        }
    }
}
/* Feed each line of the database at path, comments and over-long lines aside, to parse. */
static int database(const char *path, const char *extension,
                    void (*parse)(char *, const char *, unsigned *, char *), unsigned *matched,
                    char *result)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    char line[1024], input[2048];
    size_t used = 0;
    int overflow = 0;
    ssize_t n;
    while ((n = read(fd, input, sizeof input)) > 0) {
        for (size_t i = 0; i < (size_t)n; i++) {
            char c = input[i];
            if (c == '\n') {
                line[used] = 0;
                if (!overflow && *line != '#')
                    parse(line, extension, matched, result);
                used = 0;
                overflow = 0;
            } else if (used + 1 < sizeof line)
                line[used++] = c;
            else
                overflow = 1;
        }
    }
    if (used && !overflow && *line != '#') {
        line[used] = 0;
        parse(line, extension, matched, result);
    }
    close(fd);
    return 0;
}
const char *httpfile_mime(const char *extension, const char *builtin,
                          char result[HTTPFILE_TYPE_MAX])
{
    static const char *const globs[] = {"/usr/local/share/mime/globs2", "/usr/share/mime/globs2"};
    static const char *const files[] = {"/etc/mime.types", "/etc/apache2/mime.types",
                                        "/etc/apache/mime.types", "/etc/httpd/conf/mime.types"};
    if (!extension)
        return NULL;
    unsigned matched = 0;
    result[0] = 0;
    for (size_t i = 0; i < sizeof globs / sizeof *globs; i++) {
        if (database(globs[i], extension, glob_line, &matched, result))
            continue;
        if (builtin)
            return builtin;
        return *result ? result : NULL;
    }
    for (size_t i = 0; i < sizeof files / sizeof *files; i++)
        (void)database(files[i], extension, types_line, &matched, result);
    return *result ? result : builtin;
}
