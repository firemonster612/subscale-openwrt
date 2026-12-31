/* tailscale drive share, rename, unshare and list.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _POSIX_C_SOURCE 200809L
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/lit.h"
#include "base/path.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_out.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_write.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char drive_path[] = "/localapi/v0/drive/shares";

static int absolute_path(char out[IPN_DRIVE_SHARES_CAP], const char *path)
{
    size_t pos = 0;
    if (*path != '/') {
        const char *pwd = getenv("PWD");
        struct stat dot, logical;
        if (pwd && *pwd == '/' && !stat(".", &dot) && !stat(pwd, &logical) &&
            dot.st_dev == logical.st_dev && dot.st_ino == logical.st_ino) {
            if (fmt_copy(out, IPN_DRIVE_SHARES_CAP, pwd) >= IPN_DRIVE_SHARES_CAP)
                return cli_fail("share path exceeds the storage limit");
        } else if (!getcwd(out, IPN_DRIVE_SHARES_CAP))
            return cli_fail("getwd: %s", go_errno_text(errno));
        pos = strlen(out);
        if (pos < IPN_DRIVE_SHARES_CAP - 1)
            out[pos++] = '/';
    }
    if (fmt_copy(out + pos, IPN_DRIVE_SHARES_CAP - pos, path) >= IPN_DRIVE_SHARES_CAP - pos)
        return cli_fail("share path exceeds the storage limit");
    path_clean(out);
    return 0;
}

static void quote(const char *arg)
{
    char out[4 * IPN_DRIVE_SHARES_CAP + 3];
    flag_quote(out, sizeof out, arg);
    cli_out(out, strlen(out));
}

int cli_drive_share(int argc, char **argv)
{
    if (argc != 2)
        return cli_fail("usage: tailscale drive share <name> <path>");
    char path[IPN_DRIVE_SHARES_CAP], body[IPN_DRIVE_SHARES_CAP];
    if (absolute_path(path, argv[1]))
        return 1;
    struct json_w w;
    json_w_init(&w, body, sizeof body);
    json_obj(&w);
    if (*argv[0])
        json_key_str(&w, "name", argv[0]);
    json_key_str(&w, "path", path);
    json_obj_end(&w);
    if (w.overflow)
        return cli_fail("share exceeds the storage limit");
    const struct lc_request q = {
        .method = "PUT", .path = drive_path, .body = body, .length = (int64_t)w.len};
    struct lc_response response;
    if (lc_expect(&q, 201, &response))
        return 1;
    cli_out(LIT("Sharing "));
    quote(argv[1]);
    cli_out(LIT(" as "));
    quote(argv[0]);
    cli_out(LIT("\n"));
    return 0;
}

int cli_drive_rename(int argc, char **argv)
{
    if (argc != 2)
        return cli_fail("usage: tailscale drive rename <oldname> <newname>");
    char body[2 * IPN_DRIVE_SHARES_CAP];
    struct json_w w;
    json_w_init(&w, body, sizeof body);
    json_arr(&w);
    json_str(&w, argv[0], strlen(argv[0]));
    json_str(&w, argv[1], strlen(argv[1]));
    json_arr_end(&w);
    if (w.overflow)
        return cli_fail("share name exceeds the storage limit");
    struct lc_response response;
    if (lc_post(drive_path, body, w.len, 204, &response))
        return 1;
    cli_out(LIT("Renamed share "));
    quote(argv[0]);
    cli_out(LIT(" to "));
    quote(argv[1]);
    cli_out(LIT("\n"));
    return 0;
}

int cli_drive_unshare(int argc, char **argv)
{
    if (argc != 1)
        return cli_fail("usage: tailscale drive unshare <name>");
    const struct lc_request q = {.method = "DELETE",
                                 .path = drive_path,
                                 .body = argv[0],
                                 .length = (int64_t)strlen(argv[0])};
    struct lc_response response;
    if (lc_expect(&q, 204, &response))
        return 1;
    cli_out(LIT("No longer sharing "));
    quote(argv[0]);
    cli_out(LIT("\n"));
    return 0;
}

static const char *const columns[] = {"name", "path", "who"};
enum {
    DRIVE_COLUMNS = sizeof columns / sizeof columns[0]
};

static void repeat(char c, size_t n)
{
    char block[64];
    memset(block, c, sizeof block);
    while (n) {
        size_t k = n < sizeof block ? n : sizeof block;
        cli_out(block, k);
        n -= k;
    }
}

static void print_cell(const char *text, size_t width)
{
    size_t runes = 0;
    for (const unsigned char *p = (const unsigned char *)text; *p; p++)
        runes += (*p & 0xc0) != 0x80;
    cli_out(text, strlen(text));
    if (width > runes)
        repeat(' ', width - runes);
    cli_out(LIT("    "));
}

static void print_table(struct cli_json_view shares, const size_t widths[DRIVE_COLUMNS])
{
    print_cell("name", widths[0]);
    print_cell("path", widths[1]);
    cli_out(LIT("as\n"));
    for (size_t i = 0; i < DRIVE_COLUMNS; i++) {
        repeat('-', widths[i]);
        if (i < DRIVE_COLUMNS - 1)
            cli_out(LIT("    "));
    }
    cli_out(LIT("\n"));
    size_t cursor = 0;
    struct cli_json_view item;
    while ((item = cli_json_item(shares, &cursor)).json) {
        for (size_t i = 0; i < DRIVE_COLUMNS; i++) {
            char text[IPN_DRIVE_SHARES_CAP];
            cli_json_text(item, columns[i], text, sizeof text);
            if (i < DRIVE_COLUMNS - 1)
                print_cell(text, widths[i]);
            else
                cli_out(text, strlen(text));
        }
        cli_out(LIT("\n"));
    }
}

int cli_drive_list(int argc, char **argv)
{
    (void)argv;
    if (argc)
        return cli_fail("usage: tailscale drive list");
    struct lc_response response;
    if (lc_get(drive_path, &response))
        return 1;
    struct cli_json_view shares = lc_json(&response), item;
    size_t cursor = 0, widths[DRIVE_COLUMNS] = {4, 4, 2};
    while ((item = cli_json_item(shares, &cursor)).json) {
        for (size_t i = 0; i < DRIVE_COLUMNS; i++) {
            char text[IPN_DRIVE_SHARES_CAP];
            cli_json_text(item, columns[i], text, sizeof text);
            if (strlen(text) > widths[i])
                widths[i] = strlen(text);
        }
    }
    print_table(shares, widths);
    return 0;
}
