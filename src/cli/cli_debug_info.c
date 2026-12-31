/* CLI-local environment, filesystem and socket diagnostics.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/lit.h"
#include "cli/cli_commands.h"
#include "cli/cli_out.h"
#include "cli/cli_socket.h"
#include <dirent.h>
#include <errno.h>
#include <string.h>
#include <sys/stat.h>

extern char **environ;

int cli_debug_env(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    for (char **p = environ; *p; p++) {
        cli_out(*p, strlen(*p));
        cli_out(LIT("\n"));
    }
    return 0;
}

int cli_debug_creds(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    fd_printf_stdout("curl --unix-socket " TS_DEFAULT_SOCKET_PATH " "
                     "http://local-tailscaled.sock/localapi/v0/status\n");
    return 0;
}

static void mode_text(mode_t mode, char text[24])
{
    size_t n = 0;
    if (S_ISDIR(mode))
        text[n++] = 'd';
    if (S_ISLNK(mode))
        text[n++] = 'L';
    if (S_ISCHR(mode) || S_ISBLK(mode))
        text[n++] = 'D';
    if (S_ISFIFO(mode))
        text[n++] = 'p';
    if (S_ISSOCK(mode))
        text[n++] = 'S';
    if (mode & S_ISUID)
        text[n++] = 'u';
    if (mode & S_ISGID)
        text[n++] = 'g';
    if (S_ISCHR(mode))
        text[n++] = 'c';
    if (mode & S_ISVTX)
        text[n++] = 't';
    if (!n)
        text[n++] = '-';
    for (unsigned i = 0; i < 9; i++) {
        char permission = "rwx"[i % 3];
        if (!(mode & (1u << (8 - i))))
            permission = '-';
        text[n++] = permission;
    }
    text[n] = 0;
}

static void directory(const char *path)
{
    DIR *dir = opendir(path);
    if (!dir)
        return;
    char names[26][256] = {{0}};
    unsigned count = 0;
    struct dirent *e;
    while ((e = readdir(dir))) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
            continue;
        unsigned pos = count < 26 ? count++ : 25;
        if (pos == 25 && names[pos][0] && strcmp(e->d_name, names[pos]) >= 0)
            continue;
        while (pos && strcmp(e->d_name, names[pos - 1]) < 0) {
            memmove(names[pos], names[pos - 1], sizeof names[pos]);
            pos--;
        }
        fmt_copy(names[pos], sizeof names[pos], e->d_name);
    }
    closedir(dir);
    for (unsigned i = 0; i < count; i++)
        if (i == 25)
            fd_printf_stdout("  ...\n");
        else
            fd_printf_stdout("  - %s\n", names[i]);
}

int cli_debug_stat(int argc, char **argv)
{
    for (int i = 0; i < argc; i++) {
        struct stat st;
        if (lstat(argv[i], &st)) {
            fd_printf_stdout("%s: lstat %s: %s\n", argv[i], argv[i], go_errno_text(errno));
            continue;
        }
        char mode[24];
        mode_text(st.st_mode, mode);
        fd_printf_stdout("%s: %s, %lld\n", argv[i], mode, (long long)st.st_size);
        if (S_ISDIR(st.st_mode))
            directory(argv[i]);
    }
    return 0;
}
