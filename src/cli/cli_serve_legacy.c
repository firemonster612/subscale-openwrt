/* Recognize legacy serve syntax and print its v2 migration command.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/parse.h"
#include "cli/cli_serve_internal.h"
#include "serveconfig/serve_config.h"
#include <stdint.h>
#include <string.h>

int cli_serve_legacy(int argc, char **argv, enum cli_serve_product product)
{
    size_t total = 0;
    for (int i = 0; i < argc; i++) {
        size_t n = strlen(argv[i]);
        if (n > SERVE_STRING_MAX || total > SERVE_STRING_MAX - n)
            return 0;
        total += n;
    }
    char translation[2048] = "";
    if (product == CLI_PRODUCT_FUNNEL) {
        uint64_t port;
        if (argc != 2 || parse_u64(argv[0], strlen(argv[0]), 10, &port) || port > 65535 ||
            (strcmp(argv[1], "on") != 0 && strcmp(argv[1], "off") != 0))
            return 0;
    } else {
        int off = argc > 1 && !strcmp(argv[argc - 1], "off");
        int count = argc - off;
        if (!count)
            return 0;
        char type[32], port[32] = "";
        const char *sep = strchr(argv[0], ':');
        fmt(type, sizeof type, "%.*s", (int)(sep ? sep - argv[0] : (long)strlen(argv[0])), argv[0]);
        if (sep)
            fmt_copy(port, sizeof port, sep + 1);
        int web = !strcmp(type, "http") || !strcmp(type, "https");
        int tcp = !strcmp(type, "tcp") || !strcmp(type, "tls-terminated-tcp");
        if ((!web && !tcp) || (!sep && !web))
            return 0;
        if (!sep)
            fmt_copy(port, sizeof port, !strcmp(type, "http") ? "80" : "443");
        int want = web ? 3 : 2;
        if (count != want && !(off && count == want - 1))
            return 0;
        char mount[SERVE_KEY_MAX];
        if (web && (!*argv[1] || cli_serve_mount(mount, argv[1])))
            return 0;
        size_t n = fmt(translation, sizeof translation, "tailscale serve --bg");
        if (strcmp(type, "https") != 0 || strcmp(port, "443") != 0)
            n += fmt(translation + n, sizeof translation - n, " --%s %s", type, port);
        if (web && strcmp(argv[1], "/") != 0)
            n += fmt(translation + n, sizeof translation - n, " --set-path %s", argv[1]);
        if (!off || count == want) {
            char quoted[1024];
            const char *target = argv[count - 1];
            if (strchr(target, ' ')) {
                flag_quote(quoted, sizeof quoted, target);
                target = quoted;
            }
            n += fmt(translation + n, sizeof translation - n, " %s", target);
        }
        if (off)
            fmt(translation + n, sizeof translation - n, " off");
    }
    fd_printf(2, "Error: the CLI for serve and funnel has changed.");
    if (translation[0]) {
        fd_printf(2, " You can run the following command instead:\n\t- ");
        write_all(2, translation, strlen(translation));
        fd_printf(2, "\n");
    }
    fd_printf(2,
              "\nPlease see https://tailscale.com/kb/1242/tailscale-serve for more information.\n");
    return 1;
}
