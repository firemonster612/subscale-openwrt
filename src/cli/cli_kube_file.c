/* Read, merge and write the kubeconfig path selected by Kubernetes' environment. */
/* Ported from Tailscale cmd/tailscale/cli/configure-kube.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/fs.h"
#include "base/go_errno.h"
#include "base/lit.h"
#include "base/path.h"
#include "base/random.h"
#include "cli/cli.h"
#include "cli/cli_http.h"
#include "cli/cli_kube.h"
#include "cli/cli_kube_yaml.h"
#include "cli/cli_scratch.h"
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
    KUBE_CONFIG_INPUT_MAX = 1024 * 1024,
    KUBE_CONFIG_OUTPUT_MAX = 2 * 1024 * 1024,
    KUBE_CONFIG_INPUT_CAP = KUBE_CONFIG_INPUT_MAX + 1,
    KUBE_TEMP_TRIES = 10000
};

/* A KUBECONFIG list element can exceed both PATH_MAX and the CLI error buffer. */
static int long_path_error(const char *path, size_t length)
{
    (void)write_all(STDERR_FILENO, LIT("cannot write kubeconfig at \""));
    for (size_t at = 0; at < length;) {
        enum {
            QUOTE_CHUNK = 256
        };
        char quoted[4 * QUOTE_CHUNK + 3];
        size_t n = length - at;
        if (n > QUOTE_CHUNK) {
            n = QUOTE_CHUNK;
            while (n > QUOTE_CHUNK - 4 && ((unsigned char)path[at + n] & 0xc0) == 0x80)
                --n;
        }
        size_t used = flag_quote_bytes(quoted, sizeof quoted, path + at, n);
        (void)write_all(STDERR_FILENO, quoted + 1, used - 2);
        at += n;
    }
    (void)write_all(STDERR_FILENO, LIT("\": stat "));
    (void)write_all(STDERR_FILENO, path, length);
    const char *error = go_errno_text(ENAMETOOLONG);
    (void)write_all(STDERR_FILENO, LIT(": "));
    (void)write_all(STDERR_FILENO, error, strlen(error));
    (void)write_all(STDERR_FILENO, LIT("\n"));
    return 1;
}

static int choose_path(char path[PATH_MAX])
{
    const char *list = getenv("KUBECONFIG");
    if (!list || !*list) {
        const char *home = getenv("HOME");
        if (fmt(path, PATH_MAX, "%s%s.kube/config", home ? home : "", home && *home ? "/" : "") >=
            PATH_MAX)
            return cli_fail("cannot write kubeconfig: %s", go_errno_text(ENAMETOOLONG));
        path_clean(path);
        return 0;
    }

    for (;;) {
        size_t n = strcspn(list, ":");
        if (n >= PATH_MAX)
            return long_path_error(list, n);
        memcpy(path, list, n);
        path[n] = 0;
        struct stat st;
        if (!stat(path, &st)) {
            if (!S_ISDIR(st.st_mode))
                return 0;
        } else if (errno != ENOENT)
            return 0;
        if (!list[n])
            return 0;
        list += n + 1;
    }
}

static void parent_path(char path[PATH_MAX])
{
    char *sep = strrchr(path, '/');
    if (!sep)
        memcpy(path, ".", 2);
    else
        sep[sep == path] = 0;
    path_clean(path);
}

static int path_error(const char *prefix, const char *op, const char *path, int error)
{
    return cli_fail("%s%s %s: %s", prefix, op, path, go_errno_text(error));
}

static int access_error(const char *path, const char *op, const char *at, int error)
{
    char quoted[4 * PATH_MAX + 3];
    flag_quote(quoted, sizeof quoted, path);
    return cli_fail("cannot write kubeconfig at %s: %s %s: %s", quoted, op, at,
                    go_errno_text(error));
}

static int probe_directory(const char *path, const char *dir)
{
    static const char prefix[] = ".tailscale-kubeconfig-";
    enum {
        UINT32_DECIMAL = 10
    };
    char test[PATH_MAX + sizeof prefix + UINT32_DECIMAL];
    const char *slash = dir[strlen(dir) - 1] == '/' ? "" : "/";
    size_t length = fmt(test, sizeof test, "%s%s%s", dir, slash, prefix);
    for (unsigned attempt = 0; attempt < KUBE_TEMP_TRIES; attempt++) {
        uint32_t suffix;
        random_bytes(&suffix, sizeof suffix);
        fmt(test + length, sizeof test - length, "%u", suffix);
        int fd = open(test, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (fd >= 0) {
            close(fd);
            return unlink(test) ? access_error(path, "remove", test, errno) : 0;
        }
        if (errno != EEXIST)
            return access_error(path, "open", test, errno);
    }
    fmt_copy(test + length, sizeof test - length, "*");
    return access_error(path, "createtemp", test, EEXIST);
}

static int probe_writable(const char *path, const char *at, mode_t mode)
{
    if (S_ISDIR(mode))
        return probe_directory(path, at);
    int fd = open(at, O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        return access_error(path, "open", at, errno);
    return close(fd) ? access_error(path, "close", at, errno) : 0;
}

static int check_writable(const char *path)
{
    char at[PATH_MAX];
    fmt_copy(at, sizeof at, path);
    for (;;) {
        struct stat st;
        if (!stat(at, &st))
            return probe_writable(path, at, st.st_mode);
        if (errno != ENOENT)
            return access_error(path, "stat", at, errno);
        if (!strcmp(at, ".") || !strcmp(at, "/"))
            return 0;
        parent_path(at);
    }
}

static int make_parent(const char *path)
{
    char dir[PATH_MAX];
    fmt_copy(dir, sizeof dir, path);
    parent_path(dir);
    struct stat st;
    if (!stat(dir, &st))
        return 0;
    if (errno != ENOENT)
        return path_error("", "stat", dir, errno);
    size_t failed;
    if (fs_mkdir_all(dir, 0755, &failed)) {
        dir[failed] = 0;
        return access_error(path, "mkdir", dir, errno);
    }
    return 0;
}

static int read_config(const char *path, char *buf, size_t *length)
{
    *length = 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT ? 0 : path_error("reading kubeconfig: ", "open", path, errno);
    int error = 0;
    while (*length <= KUBE_CONFIG_INPUT_MAX) {
        ssize_t n = read(fd, buf + *length, KUBE_CONFIG_INPUT_CAP - *length);
        if (!n)
            break;
        if (n < 0) {
            if (errno == EINTR)
                continue;
            error = errno;
            break;
        }
        *length += (size_t)n;
    }
    close(fd);
    if (error)
        return path_error("reading kubeconfig: ", "read", path, error);
    if (*length > KUBE_CONFIG_INPUT_MAX)
        return cli_fail("kubeconfig input exceeds %u bytes", (unsigned)KUBE_CONFIG_INPUT_MAX);
    return 0;
}

static int write_config(const char *path, const char *buf, size_t length)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0)
        return path_error("", "open", path, errno);
    int error = write_all(fd, buf, length) ? errno : 0;
    int closed = close(fd);
    if (error)
        return path_error("", "write", path, error);
    return closed ? path_error("", "close", path, errno) : 0;
}

int cli_kubeconfig_write(const char *name, const char *server)
{
    char path[PATH_MAX];
    if (choose_path(path) || check_writable(path) || make_parent(path))
        return 1;

    int borrow_input = (int)CLI_SCRATCH_MAX >= (int)KUBE_CONFIG_INPUT_CAP;
    int borrow_output = (int)CLI_RESPONSE_MAX >= (int)KUBE_CONFIG_OUTPUT_MAX;
    char *input = borrow_input ? cli_scratch_take() : cli_kube_yaml_buffer(KUBE_CONFIG_INPUT_CAP);
    char *output =
        borrow_output ? lc_response_buffer() : cli_kube_yaml_buffer(KUBE_CONFIG_OUTPUT_MAX);
    size_t length = 0, written = 0;
    int err = !input || !output ? cli_fail("cannot allocate kubeconfig buffers")
                                : read_config(path, input, &length);
    if (!err)
        written = cli_kubeconfig_merge(input, length, name, server, output, KUBE_CONFIG_OUTPUT_MAX);
    if (borrow_input)
        cli_scratch_give();
    else
        cli_kube_yaml_release(input, KUBE_CONFIG_INPUT_CAP);
    if (!err) {
        if (written == SIZE_MAX)
            err = cli_fail("kubeconfig output exceeds %u bytes", (unsigned)KUBE_CONFIG_OUTPUT_MAX);
        else
            err = written ? write_config(path, output, written) : cli_fail("invalid kubeconfig");
    }
    if (!borrow_output)
        cli_kube_yaml_release(output, KUBE_CONFIG_OUTPUT_MAX);
    return err;
}
