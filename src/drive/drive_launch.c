/* Run the file server via sudo, su, or the current non-root daemon user.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "drive/drive_launch.h"
#include "base/hex.h"
#include "base/lit.h"
#include "base/parse.h"
#include "base/proc.h"
#include "drive/drive_internal.h"
#include "prefs/ipn_prefs.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

enum {
    DRIVE_ARGV_MAX = 2 * DRIVE_SHARE_LIMIT + 8,
    /* An apostrophe becomes five bytes. Each argument also gets space and quotes. */
    DRIVE_SU_COMMAND_MAX = 5 * (PATH_MAX + IPN_DRIVE_SHARES_CAP) + 3 * DRIVE_ARGV_MAX
};

extern char **environ;

static int find_helper(const char *name, char path[static PATH_MAX])
{
    const char *dir = getenv("PATH");
    if (!dir || !*dir)
        return ENOENT;
    size_t name_size = strlen(name) + 1;
    while (dir) {
        size_t len = strcspn(dir, ":");
        if (len + name_size < PATH_MAX) {
            memcpy(path, dir, len);
            if (len)
                path[len++] = '/';
            memcpy(path + len, name, name_size);
            struct stat st;
            if (!stat(path, &st) && !S_ISDIR(st.st_mode) &&
                !faccessat(AT_FDCWD, path, X_OK, AT_EACCESS))
                return *path == '/' ? 0 : EACCES;
        }
        dir = strchr(dir, ':');
        if (dir)
            dir++;
    }
    return ENOENT;
}

static int spawn(const char *const args[], int out, pid_t *pid)
{
    char *env[] = {"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", NULL, NULL, NULL};
    const char *program = args[0];
    char path[PATH_MAX];
    if (*program == '/') {
        for (char **var = environ; *var; var++) {
            if (!strncmp(*var, LIT("HOME=")))
                env[2] = *var;
            else if (!strncmp(*var, LIT("USER=")))
                env[3] = *var;
        }
        if (!env[2]) {
            env[2] = env[3];
            env[3] = NULL;
        }
    } else {
        int err = find_helper(program, path);
        if (err)
            return err;
        program = path;
    }
    return proc_spawn_group(program, args, out, out < 0 ? -1 : STDERR_FILENO, env, pid);
}

/* Quote for a shell using the same single-quote substitution as Tailscale v1.104.7. */
static char *quote(char *out, const char *arg)
{
    *out++ = ' ';
    *out++ = '\'';
    for (; *arg; arg++) {
        if (*arg == '\'') {
            memcpy(out, LIT("'\"'\"'"));
            out += sizeof "'\"'\"'" - 1;
        } else {
            *out++ = *arg;
        }
    }
    *out++ = '\'';
    return out;
}

static int launch_su(const char *owner, const char *const *args, int out, pid_t *pid)
{
    char command[DRIVE_SU_COMMAND_MAX];
    if (out >= 0) {
        memcpy(command, "exec", sizeof "exec" - 1);
        char *end = command + sizeof "exec" - 1;
        for (size_t i = 0; args[i]; i++)
            end = quote(end, args[i]);
        *end = 0;
    }
    const char *argv[] = {"su", "-c", out < 0 ? "true" : command, "--", owner, NULL};
    return spawn(argv, out, pid);
}

int drive_launch(enum drive_launch_method method, const char *owner, const char *const *args,
                 int out, pid_t *pid)
{
    if (method == DRIVE_SU)
        return launch_su(owner, args, out, pid);
    if (method == DRIVE_SELF)
        return getuid() && geteuid() ? spawn(args, out, pid) : EPERM;
    const char *argv[DRIVE_ARGV_MAX] = {"sudo", "-n", "-u", owner, "--", args[0], NULL};
    if (out < 0)
        argv[6] = "-h";
    else
        for (size_t i = 1; args[i]; i++)
            argv[5 + i] = args[i];
    return spawn(argv, out, pid);
}

static int valid_endpoint(const char *line, size_t n)
{
    if (n <= DRIVE_TOKEN_LEN + sizeof "|127.0.0.1:" - 1 ||
        memcmp(line + DRIVE_TOKEN_LEN, LIT("|127.0.0.1:")) != 0)
        return 0;
    for (size_t i = 0; i < DRIVE_TOKEN_LEN; i++)
        if (hex_digit((unsigned char)line[i]) < 0)
            return 0;
    const char *port = line + DRIVE_TOKEN_LEN + sizeof "|127.0.0.1:" - 1;
    uint64_t value = 0;
    return !parse_u64(port, n - (size_t)(port - line), 10, &value) && value && value <= UINT16_MAX;
}

int drive_launch_read_endpoint(int fd, char *line, uint8_t cap, uint8_t *used)
{
    ssize_t n = read(fd, line + *used, cap - *used);
    if (n < 0 && (errno == EINTR || errno == EAGAIN))
        return 0;
    if (n <= 0)
        return -1;
    *used += (uint8_t)n;
    char *end = memchr(line, '\n', *used);
    if (!end)
        return *used < cap ? 0 : -1;
    if (!valid_endpoint(line, (size_t)(end - line)))
        return -1;
    *end = 0;
    return 1;
}
