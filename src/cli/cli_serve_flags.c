/* Validate serve's structured string flags before editing configuration.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/ascii.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "cli/cli.h"
#include "cli/cli_dns_name.h"
#include "cli/cli_frame.h"
#include "cli/cli_serve_internal.h"
#include "cli/cli_serve_services.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <string.h>

static int capability_char(unsigned char c)
{
    return ascii_is_alnum((char)c) || c == '-' || c >= 128;
}
static int capability(const char *s, size_t n)
{
    size_t slash = 0, dots = 0, label = 0;
    for (; slash < n && s[slash] != '/'; slash++) {
        if (s[slash] == '.') {
            if (!label)
                return 0;
            label = 0;
            dots++;
        } else if (capability_char((unsigned char)s[slash]))
            label++;
        else
            return 0;
    }
    if (!dots || !label || slash + 1 >= n)
        return 0;
    for (size_t i = slash + 1; i < n; i++)
        if (s[i] != '/' && !capability_char((unsigned char)s[i]))
            return 0;
    return 1;
}
static int flag_error(const char *name, const char *value)
{
    char quoted[2048];
    flag_quote(quoted, sizeof quoted, value);
    fd_printf(2, "invalid value %s for flag -%s: %s\n", quoted, name, cli_error_text());
    cli_usage(0, NULL);
    cli_clear_error();
    return CLI_EXIT_USAGE;
}
int cli_serve_service_flag(const char *name)
{
    if (!*name || !cli_service_name_valid(name))
        return 0;
    char quoted[256];
    flag_quote(quoted, sizeof quoted, name);
    cli_fail("invalid service name: %s", quoted);
    return flag_error("service", name);
}
int cli_serve_flags(struct json_w *out)
{
    int rc = cli_serve_service_flag(cli_flag_str("service", ""));
    if (rc)
        return rc;
    const char *caps = cli_flag_str("accept-app-caps", "");
    if (!*caps)
        return 0;
    json_arr(out);
    for (const char *p = caps; *p;) {
        const char *next = p + strcspn(p, ","), *end = p + ascii_trim_space(&p, (size_t)(next - p));
        if (!capability(p, (size_t)(end - p))) {
            char text[1024], quoted[2048];
            fmt(text, sizeof text, "%.*s", (int)(end - p), p);
            flag_quote(quoted, sizeof quoted, text);
            cli_fail("%s does not match the form {domain}/{name}, where domain must be a fully "
                     "qualified domain name",
                     quoted);
            return flag_error("accept-app-caps", caps);
        }
        json_str(out, p, (size_t)(end - p));
        p = *next ? next + 1 : next;
    }
    json_arr_end(out);
    return 0;
}
