/* Request and print diagnostic markers with the reference record prompt. */
/* After cmd/tailscale/cli, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/lit.h"
#include "base/url.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_out.h"
#include "localapi/localapi_bugreport.h"
#include "proto/http1.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>

static int record_body(void *ctx, const uint8_t *data, size_t len)
{
    (void)ctx;
    cli_out((const char *)data, len);
    return 0;
}
static int record_request(const char *path)
{
    int fd = lc_dial(path);
    if (fd < 0)
        return 1;
    const struct lc_request q = {.method = "POST", .path = path, .length = -1};
    if (lc_write_head(fd, &q)) {
        close(fd);
        return cli_fail("bugreport: request failed");
    }
    fd_printf_stdout("Recording started; please reproduce your issue and then press Enter...\n");
    char c;
    ssize_t n;
    do {
        n = read(0, &c, 1);
    } while ((n > 0 && c != '\n') || (n < 0 && errno == EINTR));
    if (lc_write(&fd, (const uint8_t *)LIT("0\r\n\r\n"))) {
        close(fd);
        return cli_fail("bugreport: request failed");
    }
    struct http1 parser;
    http1_init(&parser, NULL, record_body, NULL);
    if (lc_read(fd, &parser) != CLI_LC_OK)
        return cli_fail("bugreport: invalid response");
    if (parser.status != 200)
        return cli_fail("%u %s", parser.status, http1_reason(parser.status));
    fd_printf_stdout(
        "Please provide both bugreport markers above to the support team or GitHub issue.\n");
    return 0;
}
int cli_bugreport(int argc, char **argv)
{
    if (argc > 1)
        return cli_fail("unknown arguments");
    char note[LOCALAPI_BUGREPORT_NOTE_MAX + 1] = "", path[1024];
    if (argc && url_escape(note, sizeof note, argv[0]))
        return cli_fail("note too long");
    int record = cli_flag_bool("record", 0);
    fmt(path, sizeof path, "/localapi/v0/bugreport?note=%s&diagnose=%s&record=%s", note,
        cli_flag_bool("diagnose", 0) ? "true" : "false", record ? "true" : "false");
    if (record)
        return record_request(path);
    struct lc_response r;
    if (lc_post(path, NULL, 0, 200, &r))
        return 1;
    cli_out(r.body, r.len);
    return 0;
}
