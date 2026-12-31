#define _GNU_SOURCE
/* The CLI's standard output: plain writes, Go's JSON indentation and the log prefix, and
 * the yes/no prompt. */
#include "cli/cli_out.h"
#include "base/ascii.h"
#include "base/fmt.h"
#include "base/utf8.h"
#include "cli/cli_scratch.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

void cli_out(const char *s, size_t n)
{
    write_all(1, s, n);
}

static void json_put(void *ctx, const char *s, size_t n)
{
    struct cli_json_output *out = ctx;
    if (n > out->cap - out->used) {
        cli_out(out->buf, out->used);
        out->used = 0;
    }
    if (n > out->cap) {
        cli_out(s, n);
        return;
    }
    memcpy(out->buf + out->used, s, n);
    out->used += n;
}

void cli_json_output_open(struct cli_json_output *out, char *buf, size_t cap)
{
    cli_json_output_start(out, buf, cap, "  ");
}

void cli_json_output_start(struct cli_json_output *out, char *buf, size_t cap, const char *indent)
{
    out->buf = buf;
    out->cap = cap;
    out->used = 0;
    out->window = (struct json_window){.indent = indent, .write = json_put, .ctx = out};
    json_w_window(&out->w, &out->window);
}

void cli_json_output_close(struct cli_json_output *out)
{
    json_window_end(&out->window, JSON_WINDOW_NEWLINE);
    cli_out(out->buf, out->used);
}

int cli_out_json_in(char *pretty, size_t cap, const char *json, size_t n, const char *indent,
                    const char *line_prefix)
{
    size_t len = json_indent(pretty, cap, json, n, indent);
    if (len == (size_t)-1)
        return -1;
    size_t prefix = strlen(line_prefix), start = 0;
    for (size_t i = 0; prefix && i < len; i++)
        if (pretty[i] == '\n') {
            cli_out(pretty + start, i + 1 - start);
            cli_out(line_prefix, prefix);
            start = i + 1;
        }
    cli_out(pretty + start, len - start);
    return 0;
}
int cli_out_json(const char *json, size_t n, const char *indent, const char *line_prefix)
{
    int rc = cli_out_json_in(cli_scratch_take(), CLI_SCRATCH_MAX, json, n, indent, line_prefix);
    cli_scratch_give();
    return rc;
}

void cli_log_time(void)
{
    time_t now = time(NULL);
    struct tm local;
    if (!localtime_r(&now, &local))
        return;
    fd_printf(2, "%04d/%02d/%02d %02d:%02d:%02d ", local.tm_year + 1900, local.tm_mon + 1,
              local.tm_mday, local.tm_hour, local.tm_min, local.tm_sec);
}

static int prompt_rune(uint32_t *c)
{
    uint8_t bytes[4];
    size_t len = 0;
    while (read(0, bytes + len, 1) == 1)
        if (utf8_decode(bytes, ++len, c))
            return 1;
    return len != 0; /* an incomplete rune is U+FFFD */
}

int cli_yes_no(const char *msg, int dflt)
{
    if (!isatty(0) || !isatty(1))
        return dflt;
    fd_printf_stdout("%s %s ", msg, dflt ? "[Y/n]" : "[y/N]");

    char answer[sizeof "sure"];
    size_t len = 0;
    uint32_t c;
#if defined(__mips__)
    /* GCC 13 LTO can miss the rune written by utf8_decode. */
    c = 0;
#endif
    while (prompt_rune(&c) && c != '\n') {
        if (utf8_is_space(c)) {
            if (len)
                break;
            continue;
        }
        if (!c || c > 0x7f || len == sizeof answer - 1)
            return 0;
        answer[len++] = ascii_to_lower((char)c);
    }
    if (!len)
        return dflt;
    answer[len] = 0;
    return !strcmp(answer, "y") || !strcmp(answer, "yes") || !strcmp(answer, "sure");
}
