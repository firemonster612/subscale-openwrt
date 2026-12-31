/* Print the pieces of a ServeConfig that serve status and the edit confirmation share.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "cli/cli_serve_print.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "cli/cli_json.h"
#include "cli/cli_out.h"
#include "cli/cli_status.h"
#include "serveconfig/serve_config.h"
#include <string.h>
#include <sys/socket.h>

void cli_serve_sort_mounts(struct cli_serve_mounts *m, struct serve_view handlers)
{
    m->handlers = handlers;
    m->count = 0;
    size_t cursor = 0;
    char key[SERVE_KEY_MAX];
    while (serve_config_next(handlers, &cursor, key).json && m->count < SERVE_HANDLERS_MAX) {
        unsigned pos = m->count++;
        while (pos && strlen(m->keys[pos - 1]) > strlen(key)) {
            memmove(m->keys[pos], m->keys[pos - 1], sizeof m->keys[0]);
            pos--;
        }
        fmt_copy(m->keys[pos], sizeof m->keys[0], key);
    }
}
/* A Text handler shows this many characters of its text at most, the last three "...". */
enum {
    TEXT_SHOWN = 20
};
const char *cli_serve_describe(struct serve_view handler, char desc[SERVE_STRING_MAX + 1])
{
    cli_json_text((struct cli_json_view){handler.json, handler.len}, SERVE_FIELD_PATH, desc,
                  SERVE_STRING_MAX + 1);
    if (*desc)
        return "path";
    cli_json_text((struct cli_json_view){handler.json, handler.len}, SERVE_FIELD_PROXY, desc,
                  SERVE_STRING_MAX + 1);
    if (*desc)
        return "proxy";
    char text[SERVE_STRING_MAX + 1];
    cli_json_text((struct cli_json_view){handler.json, handler.len}, SERVE_FIELD_TEXT, text,
                  sizeof text);
    if (!*text)
        return "";
    if (strlen(text) > TEXT_SHOWN)
        fmt(desc, SERVE_STRING_MAX + 1, "\"%.*s...\"", TEXT_SHOWN - 3, text);
    else
        fmt(desc, SERVE_STRING_MAX + 1, "\"%s\"", text);
    return "text";
}
void cli_serve_origin(char out[CLI_SERVE_ORIGIN_MAX], const char *host, size_t len,
                      const char *port, int standard)
{
    if (standard)
        fmt(out, CLI_SERVE_ORIGIN_MAX, "%.*s", (int)len, host);
    else
        fmt(out, CLI_SERVE_ORIGIN_MAX, "%.*s:%s", (int)len, host, port);
}
int cli_serve_is_http(struct serve_view v, const char *port)
{
    return serve_config_true(serve_config_member(
        serve_config_member(serve_config_member(v, SERVE_FIELD_TCP), port), SERVE_FIELD_HTTP));
}
void cli_serve_ip_lines(const struct cli_status *st, const char *port)
{
    char ip[NETADDR_TEXT_MAX];
    for (unsigned i = 0; i < st->nips; i++) {
        int v6 = st->ips[i].family == AF_INET6;
        (void)netaddr_format(&st->ips[i], ip, sizeof ip);
        fd_printf_stdout("|-- tcp://%s%s%s:%s\n", v6 ? "[" : "", ip, v6 ? "]" : "", port);
    }
}
void cli_serve_forward_line(struct serve_view tcp)
{
    char target[SERVE_STRING_MAX + 1];
    cli_json_text((struct cli_json_view){tcp.json, tcp.len}, SERVE_FIELD_TCP_FORWARD, target,
                  sizeof target);
    fd_printf_stdout("|--> %s", strncmp(target, LIT("unix:")) != 0 ? "tcp://" : "");
    cli_out(target, strlen(target));
    cli_out(LIT("\n"));
}
