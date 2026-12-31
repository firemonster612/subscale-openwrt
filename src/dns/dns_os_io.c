/* File and child-process helpers for OS DNS configuration. Ported from Tailscale
 * net/dns, Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/proc.h"
#include "dns/dns_os_internal.h"
#include "dns/dns_resolvconf.h"
#include "tailcfg/tailcfg.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

int dns_os_read_file(const char *path, char *out, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    size_t used = 0;
    int error = 0;
    for (;;) {
        char extra;
        ssize_t n =
            read(fd, used < cap - 1 ? out + used : &extra, used < cap - 1 ? cap - 1 - used : 1);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            error = errno;
        else if (n && used == cap - 1)
            error = EOVERFLOW;
        if (n <= 0 || error)
            break;
        used += (size_t)n;
    }
    close(fd);
    out[used] = 0;
    if (error) {
        errno = error;
        return -1;
    }
    return (int)used;
}

int dns_os_file_lines(const char *path, proc_line_fn visit, void *ctx, const char **op)
{
    if (op)
        *op = "open";
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    if (op)
        *op = "read";
    int r = proc_command_read_lines(fd, visit, ctx, 0), error = errno;
    close(fd);
    errno = error;
    return r;
}

static int base_value(void *ctx, const char *value, const struct dns_resolvconf_server *server)
{
    enum {
        BASE_NAMESERVERS = 16,
        BASE_SEARCH_DOMAINS = 64
    };
    struct dns_os_base_text *base = ctx;
    if (server && base->drop_service && !server->zone && tailcfg_service_ip(&server->addr))
        return 0;
    unsigned *n = server ? &base->servers : &base->domains;
    if (*n == (server ? BASE_NAMESERVERS : BASE_SEARCH_DOMAINS))
        return 0;
    size_t cap = base->cap - base->used;
    size_t len =
        fmt(base->text + base->used, cap, server ? "nameserver %s\n" : "search %s\n", value);
    if (len >= cap) {
        errno = EOVERFLOW;
        return -1;
    }
    (*n)++;
    base->used += len;
    return 0;
}

int dns_os_base_line(void *ctx, char *line, int newline)
{
    (void)newline;
    return dns_resolvconf_parse_line(line, base_value, ctx);
}

int dns_os_write_file(const char *path, const char *p, size_t n, mode_t mode,
                      const char *error_prefix)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0)
        return dns_os_fail_set(errno, "%sopen %s: %s", error_prefix, path, go_errno_text(errno));
    int r = write_all(fd, p, n), error = errno;
    if (close(fd) && !r)
        return dns_os_fail_set(errno, "%sclose %s: %s", error_prefix, path, go_errno_text(errno));
    return r ? dns_os_fail_set(error, "%swrite %s: %s", error_prefix, path, go_errno_text(error))
             : 0;
}

int dns_os_find_command(const char *name, char *out, size_t cap)
{
    for (const char *p = getenv("PATH"), *end; p && *p; p = *end ? end + 1 : NULL) {
        end = p + strcspn(p, ":");
        struct stat st;
        if (fmt(out, cap, "%.*s/%s", (int)(end - p), p, name) < cap && !access(out, X_OK) &&
            !stat(out, &st) && S_ISREG(st.st_mode))
            return 1;
    }
    *out = 0;
    return 0;
}
