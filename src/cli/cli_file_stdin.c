#define _GNU_SOURCE
/* Unnamed stdin uses Go's UTF-8 shortcut and MIME filename inference.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/ascii.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/line_reader.h"
#include "base/utf8.h"
#include "cli/cli.h"
#include "cli/cli_file.h"
#include "proto/sniff.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <unistd.h>

enum {
    SNIFF_STDIN_MAX = 4 * 1024 * 1024
};

static int all_utf8(const uint8_t *data, size_t n)
{
    for (size_t i = 0; i < n;) {
        uint32_t rune;
        unsigned width = utf8_decode(data + i, n - i, &rune);
        if (!utf8_valid(width, rune))
            return 0;
        i += width;
    }
    return 1;
}

struct mime_lookup {
    char type[64], ext[CLI_FILE_EXT_MAX];
};

static void consider_extension(struct mime_lookup *lookup, const char *ext)
{
    char lower[CLI_FILE_EXT_MAX];
    if (strlen(ext) + 2 > sizeof lower || !*ext)
        return;
    lower[0] = '.';
    size_t i = 1;
    for (; *ext; ext++)
        lower[i++] = ascii_to_lower(*ext);
    lower[i] = 0;
    if (!*lookup->ext || strcmp(lower, lookup->ext) < 0)
        fmt_copy(lookup->ext, sizeof lookup->ext, lower);
}

static void find_glob(struct mime_lookup *lookup, char *line)
{
    char *state = NULL;
    char *weight = strtok_r(line, ":", &state);
    char *type = strtok_r(NULL, ":", &state);
    char *glob = strtok_r(NULL, ":", &state);
    if (weight && *weight != '#' && type && glob && !strcasecmp(type, lookup->type) &&
        glob[0] == '*' && glob[1] == '.' && !strpbrk(glob + 2, "?*["))
        consider_extension(lookup, glob + 2);
}

static void find_types(struct mime_lookup *lookup, char *line)
{
    char *state = NULL;
    char *type = line_reader_field(line, &state);
    if (!type || strcasecmp(type, lookup->type) != 0)
        return;
    for (char *ext = line_reader_field(NULL, &state); ext && *ext != '#';
         ext = line_reader_field(NULL, &state))
        consider_extension(lookup, ext);
}

static int search_database(struct mime_lookup *lookup, const char *path,
                           void (*parse)(struct mime_lookup *, char *))
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    struct line_reader reader = {.fd = fd};
    char line[LINE_READER_LINE_MAX];
    while (line_reader_next(&reader, line))
        parse(lookup, line);
    close(fd);
    return 0;
}

static void infer_extension(char ext[CLI_FILE_EXT_MAX], const uint8_t *data, size_t n)
{
    if (n < SNIFF_STDIN_MAX && all_utf8(data, n)) {
        fmt_copy(ext, CLI_FILE_EXT_MAX, ".txt");
        return;
    }
    const char *sniffed = sniff_content_type(data, n);
    struct mime_lookup lookup = {0};
    fmt(lookup.type, sizeof lookup.type, "%.*s", (int)strcspn(sniffed, ";"), sniffed);
    static const struct {
        const char *type, *ext;
    } builtins[] = {{"image/gif", "gif"},       {"text/html", "htm"}, {"image/jpeg", "jpeg"},
                    {"application/pdf", "pdf"}, {"image/png", "png"}, {"application/wasm", "wasm"},
                    {"image/webp", "webp"},     {"text/xml", "xml"}};
    for (size_t i = 0; i < sizeof builtins / sizeof *builtins; i++)
        if (!strcmp(builtins[i].type, lookup.type))
            consider_extension(&lookup, builtins[i].ext);
    if (search_database(&lookup, "/usr/local/share/mime/globs2", find_glob) &&
        search_database(&lookup, "/usr/share/mime/globs2", find_glob)) {
        static const char *const files[] = {"/etc/mime.types", "/etc/apache2/mime.types",
                                            "/etc/apache/mime.types", "/etc/httpd/conf/mime.types"};
        for (size_t i = 0; i < sizeof files / sizeof *files; i++)
            search_database(&lookup, files[i], find_types);
    }
    fmt_copy(ext, CLI_FILE_EXT_MAX, lookup.ext);
}

int cli_file_sniff_stdin(struct cli_file_source *source, char name[CLI_FILE_STDIN_NAME])
{
    uint8_t *data =
        mmap(NULL, SNIFF_STDIN_MAX, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (data == MAP_FAILED)
        return cli_fail("read /dev/stdin: %s", go_errno_text(errno));
    size_t len = 0;
    while (len < SNIFF_STDIN_MAX) {
        ssize_t n = read(source->fd, data + len, SNIFF_STDIN_MAX - len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0) {
            int error = errno;
            munmap(data, SNIFF_STDIN_MAX);
            return cli_fail("read /dev/stdin: %s", go_errno_text(error));
        }
        if (!n)
            break;
        len += (size_t)n;
    }
    source->prefix = data;
    source->prefix_len = len;
    char ext[CLI_FILE_EXT_MAX];
    infer_extension(ext, data, len);
    fmt(name, CLI_FILE_STDIN_NAME, "stdin%s", ext);
    return 0;
}

void cli_file_release_stdin(struct cli_file_source *source)
{
    if (source->prefix)
        munmap((void *)source->prefix, SNIFF_STDIN_MAX);
}
