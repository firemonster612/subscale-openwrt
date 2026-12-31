#define _GNU_SOURCE
/* tailscale file cp: resolve a file target and stream one or more inputs.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/flag_env.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_file.h"
#include "cli/cli_file_progress.h"
#include "cli/cli_file_status.h"
#include "cli/cli_frame.h"
#include "cli/cli_out.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int open_source(struct cli_file_source *source, const char *arg)
{
    int fd = open(arg, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return cli_fail("open %s: %s", arg, go_errno_text(errno));
    struct stat st;
    if (fstat(fd, &st)) {
        int error = errno;
        close(fd);
        return cli_fail("stat %s: %s", arg, go_errno_text(error));
    }
    if (S_ISDIR(st.st_mode)) {
        close(fd);
        return cli_fail("directories not supported");
    }
    source->size = st.st_size;
    source->fd = fd;
    source->slow = flag_env_bool("TS_DEBUG_SLOW_PUSH");
    return 0;
}

static int push_source(const struct cli_file_target *target, const char *name,
                       const struct cli_file_source *source, bool first)
{
    char escaped[CLI_FILE_ESCAPED_MAX], path[880], quoted[1024];
    if (cli_file_escape(escaped, name))
        return cli_fail("invalid filename");
    fmt(path, sizeof path, "/localapi/v0/file-put/%s/%s", target->id, escaped);
    int verbose = cli_flag_bool("verbose", 0);
    if (verbose) {
        flag_quote(quoted, sizeof quoted, name);
        cli_log_time();
        fd_printf(2, "sending %s to %s/%s/%s ...\n", quoted, target->name, target->ip, target->id);
    }
    int rc = cli_file_push(target, name, path, source, first);
    if (!rc && verbose) {
        cli_log_time();
        fd_printf(2, "sent %s\n", quoted);
    }
    return rc;
}

static int send_file(const char *arg, const struct cli_file_target *target, bool first)
{
    const char *name = cli_flag_str("name", "");
    char inferred[CLI_FILE_STDIN_NAME];
    struct cli_file_source source = {.fd = STDIN_FILENO, .size = -1};
    bool stdin_source = !strcmp(arg, "-");
    if (!stdin_source) {
        if (open_source(&source, arg))
            return 1;
        if (!*name) {
            const char *slash = strrchr(arg, '/');
            name = slash ? slash + 1 : arg;
        }
    } else if (!*name) {
        if (cli_file_sniff_stdin(&source, inferred))
            return 1;
        name = inferred;
    }
    int rc = push_source(target, name, &source, first);
    cli_file_release_stdin(&source);
    if (!stdin_source)
        close(source.fd);
    return rc;
}

int cli_file_cp(int argc, char **argv)
{
    if (cli_flag_bool("targets", 0))
        return argc ? cli_fail("invalid arguments with --targets") : cli_file_targets_list();
    if (argc < 2)
        return cli_fail("usage: tailscale file cp <files...> <target>:");
    struct cli_file_target target;
    if (cli_file_target_resolve(&target, argv[argc - 1]))
        return 1;
    if (argc > 2 && *cli_flag_str("name", ""))
        return cli_fail("can't use --name= with multiple files");
    for (int i = 0; i < argc - 1; i++)
        if (argc > 2 && !strcmp(argv[i], "-"))
            return cli_fail("can't use '-' as STDIN file when providing filename arguments");
    for (int i = 0; i < argc - 1; i++)
        if (send_file(argv[i], &target, i == 0))
            return 1;
    return 0;
}
