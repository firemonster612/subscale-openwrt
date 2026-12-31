/* The generic LocalAPI debug proxy and developer state-store writes.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/feature.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/lit.h"
#include "base/url.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_debug.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_scratch.h"
#include "proto/http1.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

/* A request body from stdin, and dev-store-set's form after it, in the scratch buffer. */
enum {
    BODY_MAX = 65536
};
struct request_text {
    char body[BODY_MAX], form[BODY_MAX];
};
_Static_assert(sizeof(struct request_text) <= CLI_SCRATCH_MAX, "the scratch holds a request");

static int stdin_body(char *input, const char **body, size_t *len, const char *read_error)
{
    *len = 0;
    while (*len < BODY_MAX - 1) {
        ssize_t n = read(0, input + *len, BODY_MAX - 1 - *len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return cli_fail(read_error, go_errno_text(errno));
        if (!n) {
            input[*len] = 0;
            *body = input;
            return 0;
        }
        *len += (size_t)n;
    }
    return cli_fail("request body exceeds 65535 bytes");
}

static int http_method(const char *s)
{
    return strlen(s) <= 7 && strspn(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") == strlen(s);
}

int cli_debug_localapi(int argc, char **argv)
{
    if (!argc)
        return cli_fail("expected at least one argument");
    const char *method = "GET";
    if (http_method(argv[0])) {
        method = *argv++;
        if (!--argc)
            return cli_fail("expected at least one argument after method");
    }
    char path[2048];
    const char *prefix;
    if (!strncmp(argv[0], LIT("/localapi/")))
        prefix = "";
    else if (strchr(argv[0], '/'))
        prefix = "/localapi/";
    else
        prefix = "/localapi/v0/";
    if (fmt(path, sizeof path, "%s%s", prefix, argv[0]) >= sizeof path)
        return cli_fail("LocalAPI path too long");
    const char *body = argc > 1 ? argv[1] : NULL;
    size_t len = body ? strlen(body) : 0;
    if (!body || strcmp(body, "-") != 0) {
        fd_printf(2, "# doing request %s %s\n", method, path);
        return cli_debug_proxy(method, path, body, len);
    }
    fd_printf(2, "# reading request body from stdin...\n");
    struct request_text *text = cli_scratch_take();
    int code = stdin_body(text->body, &body, &len, "reading Stdin: \"read /dev/stdin: %s\"");
    if (!code) {
        fd_printf(2, "# doing request %s %s\n", method, path);
        code = cli_debug_proxy(method, path, body, len);
    }
    cli_scratch_give();
    return code;
}

/* POSTs key and value (- reads it from stdin) as a form built in text. */
static int store_value(const char *key_arg, const char *value, struct request_text *text)
{
    if (!strcmp(value, "-")) {
        size_t len;
        if (stdin_body(text->body, &value, &len, "read /dev/stdin: %s"))
            return 1;
    }
    char key[256], *form = text->form;
    if (url_escape(key, sizeof key, key_arg))
        return cli_fail("state-store key exceeds LocalAPI request limit");
    size_t prefix = fmt(form, BODY_MAX, "key=%s&value=", key);
    if (url_escape(form + prefix, BODY_MAX - prefix, value))
        return cli_fail("state-store value exceeds LocalAPI request limit");
    static const struct http1_header form_type = {"Content-Type",
                                                  "application/x-www-form-urlencoded"};
    const struct lc_request q = {.method = "POST",
                                 .path = "/localapi/v0/dev-set-state-store",
                                 .headers = &form_type,
                                 .count = 1,
                                 .body = form,
                                 .length = (int64_t)strlen(form)};
    struct lc_sink sink = {0};
    return lc_stream(&q, 200, &sink);
}

int cli_debug_store(int argc, char **argv)
{
    if (argc != 2)
        return cli_fail("usage: tailscale debug dev-store-set --danger <key> <value>");
    if (!cli_flag_bool("danger", 0))
        return cli_fail("this command is dangerous; use --danger to proceed");
    struct request_text *text = cli_scratch_take();
    int code = store_value(argv[0], argv[1], text);
    cli_scratch_give();
    return code;
}

int cli_debug_component_logs(int argc, char **argv)
{
    if (argc != 1)
        return cli_fail("usage: tailscale debug component-logs [magicsock|sockstats|syspolicy]");
    if (!UTS_HAS_DEBUG)
        return cli_fail("feature not included in this build");
    int64_t ns = cli_flag_int("for", INT64_C(3600000000000));
    char component[768], path[880];
    if (url_escape(component, sizeof component, argv[0]))
        return cli_fail("component name too long");
    fmt(path, sizeof path, "/localapi/v0/component-debug-logging?component=%s&secs=%lld", component,
        (long long)(ns / 1000000000));
    struct lc_response r;
    if (lc_post(path, NULL, 0, 200, &r))
        return 1;
    char error[512], quoted[768];
    cli_json_text(lc_json(&r), "Error", error, sizeof error);
    if (*error)
        return cli_fail("%s", error);
    flag_quote(quoted, sizeof quoted, argv[0]);
    if (ns <= 0)
        fd_printf_stdout("Disabled debug logs for component %s\n", quoted);
    else {
        char duration[FMT_DURATION_MAX];
        fmt_duration(duration, sizeof duration, ns);
        fd_printf_stdout("Enabled debug logs for component %s for %s\n", quoted, duration);
    }
    return 0;
}
