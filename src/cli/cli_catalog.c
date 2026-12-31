/* Decode only the requested records or strings with bounded libzstd streaming. */
#include "cli/cli_catalog.h"
#include "base/ascii.h"
#include "base/feature.h"
#include "base/flag.h" // IWYU pragma: keep -- flag types in the generated tables.
#include "base/fmt.h"
#include "base/version.h"
#include "cli/cli_completion.h"
#include "cli_docs.inc" /* generated in build/generated*, on the include path */
#include "proto/zstd_stream.h"
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#define CLI_FLAG_TYPE(type, member) FLAG_CHECKED_TYPE(type, &((union cli_flag_value *)0)->member)
#include "base/lit.h"
#include "cli_tables.inc"
#undef CLI_FLAG_TYPE

struct selection {
    size_t skip, left, length, capacity;
    char *copy;
    int fd, string, done;
    enum cli_text_style style;
    int descriptions, flags;
    int backticks; /* FLAG_HELP back quotes still to drop */
};

static const char *json_short_escape(unsigned c)
{
    switch (c) {
    case '\n':
        return "\\n";
    case '\t':
        return "\\t";
    case '\r':
        return "\\r";
    case '\b':
        return "\\b";
    case '\f':
        return "\\f";
    case '"':
        return "\\\"";
    case '\\':
        return "\\\\";
    default:
        return NULL;
    }
}

static void emit(struct selection *s, const uint8_t *p, size_t n)
{
    char out[512];
    size_t len = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned c = p[i];
        if (UTS_HAS_COMPLETION &&
            (s->style == CLI_FIRST_LINE || s->style == CLI_FLAG_DESCRIPTION) &&
            (c == '\n' || c == '\r')) {
            s->done = 1;
            break;
        }
        if ((s->style == CLI_FLAG_HELP ||
             (UTS_HAS_COMPLETION && s->style == CLI_FLAG_DESCRIPTION)) &&
            c == '`' && s->backticks < 2) {
            s->backticks++;
            continue;
        }
        if (len + 8 >= sizeof out) {
            write_all(s->fd, out, len);
            len = 0;
        }
        if (s->style == CLI_TEMPLATE && (c == 1 || c == 2)) {
            int enabled = c == 1 ? s->descriptions : s->flags;
            memcpy(out + len, enabled ? "true" : "false", enabled ? 4 : 5);
            len += enabled ? 4 : 5;
        } else if (s->style == CLI_JSON &&
                   (c < 32 || c == '"' || c == '\\' || c == '<' || c == '>' || c == '&')) {
            const char *escape = json_short_escape(c);
            if (escape) {
                size_t k = strlen(escape);
                memcpy(out + len, escape, k + 1);
                len += k;
            } else
                len += fmt(out + len, sizeof out - len, "\\u%04x", c);
        } else {
            out[len++] = (char)c;
            if ((s->style == CLI_FLAG_HELP || s->style == CLI_USAGE) && c == '\n') {
                size_t pad = s->style == CLI_USAGE ? 2 : 5;
                memcpy(out + len, s->style == CLI_USAGE ? "  " : "    \t", pad);
                len += pad;
            }
        }
    }
    write_all(s->fd, out, len);
}

static int selected(void *ctx, const uint8_t *p, size_t n)
{
    struct selection *s = ctx;
    size_t skip = s->skip < n ? s->skip : n;
    s->skip -= skip;
    p += skip;
    n -= skip;
    if (s->skip || !n)
        return 0;
    if (s->string) {
        const uint8_t *end = memchr(p, 0, n);
        if (end) {
            n = (size_t)(end - p);
            s->done = 1;
        }
    } else if (n >= s->left) {
        n = s->left;
        s->done = 1;
    }
    if (s->copy && s->length < s->capacity) {
        size_t k = n < s->capacity - s->length ? n : s->capacity - s->length;
        memcpy(s->copy + s->length, p, k);
    } else if (s->fd >= 0)
        emit(s, p, n);
    s->length += n;
    s->left -= s->string ? 0 : n;
    return s->done;
}

static void decode(const uint8_t *data, size_t size, struct selection *s)
{
    struct zstd_stream decoder;
    zstd_stream_init(&decoder, 32768);
    int rc = zstd_stream_feed(&decoder, data, size, selected, s);
    zstd_stream_close(&decoder);
    /* Generated trusted data must decode exactly; fail without emitting invented docs. */
    if (!s->done || (rc != ZSTD_STREAM_DONE && rc != ZSTD_STREAM_EABORT)) {
        fd_printf(2, "incomplete or invalid CLI catalogue\n");
        _exit(1);
    }
}

void cli_catalog_command(unsigned index, struct cli_command *out)
{
    *out = cli_doc_commands[index];
}
#ifndef UTS_OMIT_COMPLETION
void cli_catalog_flagset_name(unsigned index, char out[CLI_PATH_MAX])
{
    uint16_t offset = cli_doc_commands[index].name;
    for (unsigned i = 0; i < sizeof cli_doc_flagset_names / sizeof cli_doc_flagset_names[0]; i++)
        if (cli_doc_flagset_names[i][0] == index) {
            offset = cli_doc_flagset_names[i][1];
            break;
        }
    cli_catalog_text(offset, out, CLI_PATH_MAX);
}
#endif
void cli_catalog_flag(unsigned index, struct cli_catalog_flag *out)
{
    *out = cli_doc_flags[index];
}

/* Command names are ASCII. These are the only non-ASCII runes in their
 * Unicode simple-fold classes, as used by Go's strings.EqualFold. */
static int command_matches(const char *name, const char *child)
{
    while (*name && *child) {
        unsigned c = (unsigned char)ascii_to_lower(*name++);
        if (c == 0xc5 && (unsigned char)*name == 0xbf) {
            c = 's';
            name++;
        } else if (c == 0xe2 && !strncmp(name, LIT("\x84\xaa"))) {
            c = 'k';
            name += 2;
        }
        if (c != (unsigned char)*child++)
            return 0;
    }
    return !*name && !*child;
}
unsigned cli_catalog_next_child(unsigned parent, unsigned after)
{
    for (unsigned i = (after > parent ? after : parent) + 1; i < CLI_CATALOG_COMMANDS; i++)
        if (cli_doc_commands[i].parent == parent)
            return i;
    return 0;
}
unsigned cli_catalog_child(unsigned parent, const char *name)
{
    for (unsigned i = cli_catalog_next_child(parent, 0); i; i = cli_catalog_next_child(parent, i)) {
        char child[CLI_PATH_MAX];
        cli_catalog_text(cli_doc_commands[i].name, child, sizeof child);
        if (command_matches(name, child))
            return i;
    }
    return 0;
}
void cli_catalog_path(unsigned index, char out[CLI_PATH_MAX])
{
    const struct cli_command *c = &cli_doc_commands[index];
    size_t n = 0;
    if (index) {
        cli_catalog_path(c->parent, out);
        n = strlen(out);
        out[n++] = ' ';
    }
    cli_catalog_text(c->name, out + n, CLI_PATH_MAX - n);
}
int cli_catalog_find_flag(unsigned command, const char *name, size_t len,
                          struct cli_catalog_flag *out)
{
    const struct cli_command *c = &cli_doc_commands[command];
    for (unsigned k = 0; k < c->nflags; k++) {
        const struct cli_catalog_flag *f = &cli_doc_flags[c->first_flag + k];
        char flag[CLI_PATH_MAX];
        if (cli_catalog_text(f->name, flag, sizeof flag) == len && !memcmp(flag, name, len)) {
            if (out)
                *out = *f;
            return (int)k;
        }
    }
    return -1;
}
size_t cli_catalog_text(uint16_t offset, char *out, size_t cap)
{
    if (offset >= CLI_COLD_BASE) {
        const char *text = (const char *)cli_doc_cold + (offset - CLI_COLD_BASE);
        size_t n = strlen(text);
        if (cap)
            fmt_copy(out, cap, text);
        return n;
    }
    struct selection s = {
        .skip = offset, .string = 1, .copy = out, .capacity = cap ? cap - 1 : 0, .fd = -1};
    decode(cli_doc_catalogue, sizeof cli_doc_catalogue, &s);
    if (cap)
        out[s.length < cap ? s.length : cap - 1] = 0;
    return s.length;
}
void cli_catalog_write(uint16_t offset, int fd, enum cli_text_style style)
{
    if (offset >= CLI_COLD_BASE) {
        const char *text = (const char *)cli_doc_cold + (offset - CLI_COLD_BASE);
        struct selection s = {.fd = fd, .style = style};
        emit(&s, (const uint8_t *)text, strlen(text));
        return;
    }
    struct selection s = {.skip = offset, .string = 1, .fd = fd, .style = style};
    decode(cli_doc_catalogue, sizeof cli_doc_catalogue, &s);
}

#ifndef UTS_OMIT_COMPLETION_SCRIPTS
int cli_catalog_script(const char *shell, int descriptions, int flags)
{
    static const struct {
        const char *name;
        size_t offset, size;
    } scripts[] = {{"bash", CLI_BASH_OFFSET, CLI_BASH_SIZE},
                   {"zsh", CLI_ZSH_OFFSET, CLI_ZSH_SIZE},
                   {"fish", CLI_FISH_OFFSET, CLI_FISH_SIZE},
                   {"powershell", CLI_POWERSHELL_OFFSET, CLI_POWERSHELL_SIZE}};
    for (unsigned i = 0; i < sizeof scripts / sizeof scripts[0]; i++) {
        if (strcmp(shell, scripts[i].name) != 0)
            continue;
        struct selection s = {.skip = scripts[i].offset,
                              .left = scripts[i].size,
                              .fd = 1,
                              .style = CLI_TEMPLATE,
                              .descriptions = descriptions,
                              .flags = flags};
        decode(cli_doc_catalogue, sizeof cli_doc_catalogue, &s);
        return 0;
    }
    return 1;
}
#endif
void cli_catalog_licenses(void)
{
    struct selection s = {.skip = CLI_LICENSES_OFFSET, .left = CLI_LICENSES_SIZE, .fd = 1};
    decode(cli_doc_catalogue, sizeof cli_doc_catalogue, &s);
}
void cli_catalog_version(void)
{
    static const char text[] = TS_VERSION_STRING;
    write_all(1, text, sizeof text - 1);
}
