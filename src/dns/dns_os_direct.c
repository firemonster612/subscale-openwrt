/* Direct mode: write /etc/resolv.conf ourselves and restore the original on close.
 * Ported from Tailscale net/dns, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/hex.h"
#include "base/log.h"
#include "base/proc.h"
#include "base/random.h"
#include "dns/dns_os_internal.h"
#include "dns/dns_resolvconf.h"
#include "os/hostinfo.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

static const char resolv[] = DNS_OS_RESOLV_CONF;
static const char backup[] = "/etc/resolv.pre-tailscale-backup.conf";

/* Best effort under enforcing SELinux, with Go's five-second restorecon timeout. */
static void relabel(struct dns_os_direct *d)
{
    if (!d->restorecon_checked) {
        d->restorecon_checked = 1;
        (void)dns_os_find_command("restorecon", d->restorecon, sizeof d->restorecon);
    }
    if (!*d->restorecon)
        return;
    char *label[] = {d->restorecon, (char *)resolv, NULL};
    d->relabel_failed = hostinfo_selinux_enforcing() &&
        proc_command_run(&(struct proc_command){.argv = label, .combined = 1, .timeout = 5},
                         dns_os_scratch, DNS_OS_CONF_CAP) != 0;
}

static int rename_read_error(const char *from, const char *op)
{
    return dns_os_fail_set(errno, "reading \"%s\" to rename: %s %s: %s", from, op, from,
                           go_errno_text(errno));
}

static int rename_write_error(const char *from, const char *to, const char *op)
{
    return dns_os_fail_set(errno, "writing to \"%s\" in rename of \"%s\": %s %s: %s", to, from, op,
                           to, go_errno_text(errno));
}

static int copy_file(const char *from, const char *to)
{
    int in = open(from, O_RDONLY | O_CLOEXEC);
    if (in < 0)
        return rename_read_error(from, "open");
    int out = open(to, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (out < 0) {
        int r = rename_write_error(from, to, "open");
        int error = errno;
        close(in);
        errno = error;
        return r;
    }
    char buf[1024];
    int r = 0;
    for (;;) {
        ssize_t n = read(in, buf, sizeof buf);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            if (n < 0)
                r = rename_read_error(from, "read");
            break;
        }
        if (write_all(out, buf, (size_t)n)) {
            r = rename_write_error(from, to, "write");
            break;
        }
    }
    if (!r && fchmod(out, 0644))
        r = dns_os_fail_set(errno, "chmod \"%s\" in rename of \"%s\": chmod %s: %s", to, from, to,
                            go_errno_text(errno));
    int error = errno;
    close(in);
    if (close(out) && !r)
        return rename_write_error(from, to, "close");
    errno = error;
    return r;
}

/* Rename, or copy and delete where a bind mount makes rename fail. Copying a
 * pre-existing resolv.conf is streamed and has no file-size limit. */
static int move_file(struct dns_os_direct *d, const char *from, const char *to)
{
    if (!d->rename_broken) {
        if (!syscall(SYS_renameat, AT_FDCWD, from, AT_FDCWD, to)) {
            if (!strcmp(to, resolv))
                relabel(d);
            return 0;
        }
        log_printf("rename of \"%s\" to \"%s\" failed (rename %s %s: %s), falling back to "
                   "copy+delete",
                   from, to, from, to, go_errno_text(errno));
        d->rename_broken = 1;
    }
    if (copy_file(from, to))
        return -1;
    if (unlink(from)) {
        int error = errno;
        if (truncate(from, 0))
            return dns_os_fail_set(errno,
                                   "remove of \"%s\" failed (remove %s: %s) and so did truncate: "
                                   "truncate %s: %s",
                                   from, from, go_errno_text(error), from, go_errno_text(errno));
    }
    if (!strcmp(to, resolv))
        relabel(d);
    return 0;
}

/* Whether resolv.conf carries our header: 1, 0, or -1 with errno. */
static int owned(const char **op)
{
    struct stat st;
    if (op)
        *op = "stat";
    if (stat(resolv, &st))
        return errno == ENOENT ? 0 : -1;
    if (!S_ISREG(st.st_mode))
        return 0;
    if (op)
        *op = "open";
    int fd = open(resolv, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    if (op)
        *op = "read";
    char buf[512];
    const size_t overlap = sizeof DNS_RESOLVCONF_MARKER - 2;
    /* A byte, because glibc's fortified read() at -Os otherwise sees an unbounded keep. */
    unsigned char keep = 0;
    int result = 0;
    for (;;) {
        ssize_t n = read(fd, buf + keep, sizeof buf - keep - 1);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            if (n < 0)
                result = -1;
            break;
        }
        size_t len = keep + (size_t)n;
        buf[len] = 0;
        if (strstr(buf, DNS_RESOLVCONF_MARKER)) {
            result = 1;
            break;
        }
        keep = (unsigned char)(len < overlap ? len : overlap);
        memmove(buf, buf + len - keep, keep);
    }
    int error = errno;
    close(fd);
    errno = error;
    return result;
}

int dns_os_direct_restore(struct dns_os_direct *d)
{
    struct stat st;
    if (stat(backup, &st))
        return errno == ENOENT ? 0 : -1;
    int ours = owned(NULL);
    if (ours < 0)
        return -1;
    if (!stat(resolv, &st) && !ours) {
        (void)unlink(backup);
        return 0;
    }
    return move_file(d, backup, resolv);
}

int dns_os_direct_set(struct dns_os_direct *d, const char *conf, size_t n)
{
    if (!n)
        return dns_os_direct_restore(d);
    struct stat st;
    if (stat(resolv, &st)) {
        if (errno != ENOENT)
            return -1;
        (void)unlink(backup);
    } else {
        int ours = owned(NULL);
        if (ours < 0 || (!ours && move_file(d, resolv, backup)))
            return -1;
    }
    uint8_t random[12];
    char hex[25], path[80];
    random_bytes(random, sizeof random);
    hex_encode(hex, random, sizeof random);
    fmt(path, sizeof path, "%s.%s.tmp", resolv, hex);
    int r = dns_os_write_file(path, conf, n, 0644, "atomicWriteFile: ");
    /* 0644 whatever the umask, as atomicWriteFile (net/dns/direct.go:633-639). */
    if (!r && chmod(path, 0644))
        r = dns_os_fail_set(errno, "atomicWriteFile: Chmod: chmod %s: %s", path,
                            go_errno_text(errno));
    if (!r)
        r = move_file(d, path, resolv);
    int error = errno;
    (void)unlink(path);
    errno = error;
    return r ? -1 : 0;
}

int dns_os_direct_base(char *out, size_t cap, char *failure, size_t failure_cap)
{
    const char *op;
    int ours = owned(&op);
    const char *path = ours > 0 ? backup : resolv;
    struct dns_os_base_text base = {.text = out, .cap = cap, .drop_service = 1};
    if (ours >= 0 && !dns_os_file_lines(path, dns_os_base_line, &base, &op))
        return (int)base.used;
    int error = errno;
    if (failure_cap)
        fmt(failure, failure_cap, "%s %s: %s", op, path, go_errno_text(error));
    errno = error;
    return -1;
}
