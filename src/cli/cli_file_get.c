#define _GNU_SOURCE
/* tailscale file get: drain the inbox with reference conflict and wait behavior.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/lit.h"
#include "base/path.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_file.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_out.h"
#include "proto/json.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

/* Where file get writes one inbox file: its name in dir, or a substitute for it. */
enum {
    FILE_PATH_MAX = 1024
};
struct target {
    const char *dir, *name;
    char path[FILE_PATH_MAX];
    int64_t size;
};
static int create_file(const char *path)
{
    return open(path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
}
static int open_failed(const char *why, const char *op, const char *path, int error)
{
    cli_fail("%s%s %s: %s", why, op, path, go_errno_text(error));
    return -1;
}
static int overwrite(const char *path)
{
    if (unlink(path)) {
        int error = errno;
        if (rmdir(path))
            return open_failed("unable to remove target file: ", "remove", path,
                               errno == ENOTDIR ? error : errno);
    }
    int fd = create_file(path);
    return fd >= 0 ? fd : open_failed("unable to overwrite: ", "open", path, errno);
}
static int create_numbered(struct target *t)
{
    char original[FILE_PATH_MAX];
    fmt_copy(original, sizeof original, t->path);
    const char *ext = strrchr(t->name, '.');
    if (!ext)
        ext = t->name + strlen(t->name);
    for (unsigned i = 1; i < 100; i++) {
        if (fmt(t->path, sizeof t->path, "%s/%.*s (%u)%s", t->dir, (int)(ext - t->name), t->name, i,
                ext) >= sizeof t->path)
            return open_failed("unable to find a name for writing: ", "open", original,
                               ENAMETOOLONG);
        path_clean(t->path);
        int fd = create_file(t->path);
        if (fd >= 0)
            return fd;
    }
    cli_fail("unable to find a name for writing %s, final attempt: open %s: %s", original, t->path,
             go_errno_text(errno));
    return -1;
}
/* openFileOrSubstitute: create the target as a new file, or settle the conflict as
 * --conflict says. */
static int open_target(void *ctx, int64_t size)
{
    struct target *t = ctx;
    if (fmt(t->path, sizeof t->path, "%s/%s", t->dir, t->name) >= sizeof t->path) {
        cli_fail("file path too long");
        return -1;
    }
    t->size = size;
    path_clean(t->path);
    int fd = create_file(t->path);
    if (fd >= 0)
        return fd;
    int error = errno;
    const char *conflict = cli_flag_str("conflict", "skip");
    if (!strcasecmp(conflict, "overwrite"))
        return overwrite(t->path);
    if (!strcasecmp(conflict, "rename"))
        return create_numbered(t);
    struct stat st;
    return open_failed(stat(t->path, &st) ? "failed to write; " : "refusing to overwrite file: ",
                       "open", t->path, error);
}
enum {
    GET_MAX_ERRORS = 100
};
static char failures[GET_MAX_ERRORS + 3][CLI_ERROR_MAX];
static unsigned failure_count;
static void save_failure(void)
{
    if (failure_count < sizeof failures / sizeof failures[0])
        fmt_copy(failures[failure_count++], CLI_ERROR_MAX, cli_error_text());
}
static int inbox_url(const char *name, char url[800])
{
    char escaped[CLI_FILE_ESCAPED_MAX];
    if (!*name || strchr(name, '/') || !strcmp(name, ".") || !strcmp(name, "..") ||
        cli_file_escape(escaped, name))
        return cli_fail("invalid filename");
    fmt(url, 800, "/localapi/v0/files/%s", escaped);
    return 0;
}

static int delete_file(const char *url, const char *name, const char *suffix)
{
    if (!cli_file_delete(url))
        return 0;
    char quoted[1024];
    flag_quote(quoted, sizeof quoted, name);
    return cli_fail("deleting %s%s: %s", quoted, suffix, cli_error_text());
}

static int receive_file(const char *name, const char *dir)
{
    char url[800];
    if (inbox_url(name, url))
        return 1;
    struct target t = {.dir = dir, .name = name};
    if (cli_file_download(url, name, t.path, open_target, &t))
        return 1;
    if (cli_flag_bool("verbose", 0))
        fd_printf_stdout("wrote %s as %s (%lld bytes)\n", name, t.path, (long long)t.size);
    return delete_file(url, name, " from inbox");
}

struct inbox {
    struct json_path path;
    const char *dir;
    char name[CLI_FILE_NAME_MAX];
    size_t total, moved, unexamined;
    int wipe, verbose, failed;
};

static int wipe_file(const char *name, int verbose)
{
    char url[800];
    if (inbox_url(name, url))
        return 1;
    if (verbose)
        fd_printf(2, "deleting %s ...\n", name);
    return delete_file(url, name, "");
}

static void inbox_entry(struct inbox *inbox)
{
    inbox->total++;
    if (inbox->wipe) {
        if (!inbox->failed)
            inbox->failed = wipe_file(inbox->name, inbox->verbose);
    } else if (inbox->dir) {
        if (failure_count > GET_MAX_ERRORS)
            inbox->unexamined++;
        else if (receive_file(inbox->name, inbox->dir))
            save_failure();
        else
            inbox->moved++;
    }
}

static int inbox_token(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    struct inbox *inbox = ctx;
    struct json_path *path = &inbox->path;
    if (!path->depth && t != JSON_ARR && t != JSON_NULL)
        return -1;
    json_path_token(path, t, s, n);
    if (t == JSON_OBJ && path->depth == 2)
        inbox->name[0] = 0;
    else if (t == JSON_OBJ_END && path->depth == 1)
        inbox_entry(inbox);
    else if (t == JSON_STR && path->depth == 2 && !strcmp(path->key[2], "Name")) {
        if (truncated || n >= sizeof inbox->name || memchr(s, 0, n))
            n = 0;
        memcpy(inbox->name, s, n);
        inbox->name[n] = 0;
    }
    return 0;
}

static int list_inbox(struct inbox *inbox, const char *path)
{
    struct json_parser parser;
    char storage[CLI_FILE_NAME_MAX];
    json_init(&parser, storage, sizeof storage, inbox_token, inbox);
    return lc_get_json(path, &parser);
}

static int wait_for_file(void)
{
    struct inbox inbox = {0};
    do {
        if (list_inbox(&inbox, "/localapi/v0/files/?waitsec=3600"))
            return 1;
    } while (!inbox.total);
    return 0;
}

static int list_now(struct inbox *inbox)
{
    if (list_inbox(inbox, "/localapi/v0/files/?waitsec=0"))
        return cli_fail("getting WaitingFiles: %s", cli_error_text());
    return 0;
}

static int wipe_inbox(void)
{
    if (cli_flag_bool("wait", 0))
        return cli_fail("can't use --wait with /dev/null target");
    struct inbox inbox = {.wipe = 1, .verbose = cli_flag_bool("verbose", 0)};
    if (list_now(&inbox) || inbox.failed)
        return 1;
    if (inbox.verbose)
        fd_printf(2, "deleted %zu files\n", inbox.total);
    return 0;
}

static void get_batch(const char *dir)
{
    struct inbox inbox = {.dir = dir, .verbose = cli_flag_bool("verbose", 0)};
    const int wait = cli_flag_bool("wait", 0) || cli_flag_bool("loop", 0);
    failure_count = 0;
    for (;;) {
        if (list_now(&inbox)) {
            save_failure();
            break;
        }
        if (!wait || inbox.total)
            break;
        if (inbox.verbose)
            cli_out(LIT("waiting for file..."));
        if (wait_for_file()) {
            save_failure();
            break;
        }
    }
    if (inbox.unexamined) {
        cli_fail("too many errors in runFileGetOneBatch(). %zu files unexamined", inbox.unexamined);
        save_failure();
    }
    if (!inbox.moved && inbox.total) {
        cli_fail("moved %zu/%zu files", inbox.moved, inbox.total);
        save_failure();
    } else if (inbox.verbose)
        fd_printf_stdout("moved %zu/%zu files\n", inbox.moved, inbox.total);
}

int cli_file_get(int argc, char **argv)
{
    if (argc != 1)
        return cli_fail("usage: tailscale file get <target-directory>");
    const char *dir = argv[0];
    if (!strcmp(dir, "/dev/null"))
        return wipe_inbox();
    struct stat st;
    if (stat(dir, &st) || !S_ISDIR(st.st_mode)) {
        char quoted[CLI_ERROR_MAX];
        flag_quote(quoted, sizeof quoted, dir);
        return cli_fail("%s is not a directory", quoted);
    }
    char clean[FILE_PATH_MAX]; /* filepath.Join cleans the directory in every path it names */
    if (fmt_copy(clean, sizeof clean, dir) >= sizeof clean)
        return cli_fail("file path too long");
    path_clean(clean);
    int loop = cli_flag_bool("loop", 0);
    do {
        get_batch(clean);
        for (unsigned i = 0; i < failure_count; i++) {
            if (!loop && i + 1 == failure_count)
                return cli_fail("%s", failures[i]);
            cli_out(failures[i], strlen(failures[i]));
            cli_out(LIT("\n"));
        }
        if (failure_count)
            sleep(5);
    } while (loop);
    return 0;
}
