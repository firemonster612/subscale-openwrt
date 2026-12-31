/* Openresolv and Debian resolvconf modes: hand our config to the resolvconf program.
 * Ported from Tailscale net/dns, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/log.h"
#include "base/proc.h"
#include "dns/dns_os_internal.h"
#include <errno.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char hook[] = "/etc/resolvconf/update-libc.d/tailscale";

/* The script is the reference's Debian exclusive-mode workaround, without its
 * explanatory comments. Its generated output and recursive hook guard match. */
static const char workaround[] =
    "#!/bin/sh\nset -e\n"
    "[ -z \"$TAILSCALE_RESOLVCONF_HOOK_LOOP\" ] || exit 0\n"
    "[ -f tun-tailscale.inet ] || exit 0\n"
    "grep resolvconf /etc/resolv.conf >/dev/null || exit 0\n"
    "(\n[ ! -f /etc/resolvconf/resolv.conf.d/head ] || cat /etc/resolvconf/resolv.conf.d/head\n"
    "echo '# Tailscale workaround applied to set exclusive DNS configuration.'\n"
    "cat tun-tailscale.inet\n"
    "if [ -f /etc/resolvconf/resolv.conf.d/base ]; then\n"
    "grep -e 'sortlist ' -e 'options ' /etc/resolvconf/resolv.conf.d/base || true\nfi\n"
    "[ ! -f /etc/resolvconf/resolv.conf.d/tail ] || cat /etc/resolvconf/resolv.conf.d/tail\n"
    ") >/etc/resolv.conf\n"
    "if [ -d /etc/resolvconf/update-libc.d ]; then\n"
    "export TAILSCALE_RESOLVCONF_HOOK_LOOP=1\nexec run-parts /etc/resolvconf/update-libc.d\nfi\n";

static int install_workaround(void)
{
    static const char *const dirs[] = {"/etc/resolvconf", "/etc/resolvconf/update-libc.d"};
    for (size_t i = 0; i < sizeof dirs / sizeof *dirs; i++)
        if (mkdir(dirs[i], 0755) && errno != EEXIST)
            return dns_os_fail_set(errno, "mkdir %s: %s", dirs[i], go_errno_text(errno));
    log_printf("injecting resolvconf workaround script");
    if (dns_os_write_file(hook, workaround, sizeof workaround - 1, 0755, ""))
        return -1;
    /* atomicfile.WriteFile sets perm with f.Chmod, so 0755 whatever the umask. */
    return chmod(hook, 0755) ? dns_os_fail_set(errno, "chmod %s: %s", hook, go_errno_text(errno))
                             : 0;
}

/* The SetDNS warning for args exiting nonzero with output. */
static int resolvconf_failure(char *const *args, const char *output)
{
    char command[512];
    size_t used = dns_os_find_command(args[0], command, sizeof command)
        ? strlen(command)
        : fmt_copy(command, sizeof command, args[0]);
    for (size_t i = 1; args[i] && used < sizeof command; i++)
        used += fmt(command + used, sizeof command - used, " %s", args[i]);
    return dns_os_fail_set(EIO, "running %s: %s", command, output);
}

static int apply_resolvconf(enum dns_os_mode mode, const char *conf, size_t n)
{
    static char *const open_add[] = {"resolvconf", "-m", "0", "-x", "-a", "tailscale", NULL};
    static char *const open_del[] = {"resolvconf", "-f", "-d", "tailscale", NULL};
    static char *const deb_add[] = {"resolvconf", "-a", "tun-tailscale.inet", NULL};
    static char *const deb_del[] = {"resolvconf", "-d", "tun-tailscale.inet", NULL};
    char *const *args;
    if (mode == DNS_OS_DEBIAN)
        args = n ? deb_add : deb_del;
    else
        args = n ? open_add : open_del;
    struct proc_command cmd = {.argv = args, .input = conf, .input_len = n, .combined = 1};
    char *output = dns_os_scratch;
    int r = proc_command_run(&cmd, output, DNS_OS_CONF_CAP);
    if (r) {
        log_printf("dns: resolvconf failed: %s", output);
        return r > 0 ? resolvconf_failure(args, output) : -1;
    }
    return 0;
}

int dns_os_resolvconf_apply(enum dns_os_mode mode, int *script_installed, const char *conf,
                            size_t n)
{
    if (mode == DNS_OS_DEBIAN && !*script_installed) {
        if (install_workaround())
            return -1;
        *script_installed = 1;
    }
    return apply_resolvconf(mode, conf, n);
}

void dns_os_resolvconf_close(enum dns_os_mode mode, int *script_installed)
{
    if (apply_resolvconf(mode, NULL, 0)) {
        log_printf("dns: close: %s", go_errno_text(errno));
        return;
    }
    if (*script_installed) {
        log_printf("removing resolvconf workaround script");
        (void)unlink(hook);
    }
}

/* Debian keeps one record file per interface in the first directory that exists. */
static int debian_base(char *out, size_t cap)
{
    static const char *const dirs[] = {"/etc/resolvconf/run/interface", "/run/resolvconf/interface",
                                       "/var/run/resolvconf/interface"};
    const char *dir = dirs[0];
    struct stat st;
    for (size_t i = 0; i < sizeof dirs / sizeof *dirs; i++)
        if (!stat(dirs[i], &st)) {
            dir = dirs[i];
            break;
        }
    char *list[] = {access("/lib/resolvconf/list-records", F_OK)
                        ? "/usr/lib/resolvconf/list-records"
                        : "/lib/resolvconf/list-records",
                    NULL};
    char names[1024], path[256];
    struct proc_command cmd = {.argv = list, .cwd = dir, .timeout = 2};
    int r = proc_command_run(&cmd, names, sizeof names);
    if (r) {
        if (r > 0)
            errno = EIO;
        return -1;
    }
    struct dns_os_base_text base = {.text = out, .cap = cap};
    char *save;
    for (char *s = strtok_r(names, " \t\r\n", &save); s; s = strtok_r(NULL, " \t\r\n", &save)) {
        if (!strcmp(s, "tun-tailscale.inet"))
            continue;
        if (strchr(s, '/') || fmt(path, sizeof path, "%s/%s", dir, s) >= sizeof path) {
            errno = EOVERFLOW;
            return -1;
        }
        if (dns_os_file_lines(path, dns_os_base_line, &base, NULL) < 0 && errno != ENOENT)
            return -1;
    }
    return (int)base.used;
}

/* Openresolv merges the named interfaces' records itself; exit 2 means none. */
static int openresolv_base(char *out, size_t cap)
{
    char names[1024];
    static char *const list[] = {"resolvconf", "-i", NULL};
    int r = proc_command_run(&(struct proc_command){.argv = list}, names, sizeof names);
    if (r == 2) {
        out[0] = 0;
        return 0;
    }
    if (r) {
        if (r > 0)
            errno = EIO;
        return -1;
    }
    char *args[34] = {"resolvconf", "-l"};
    size_t count = 2;
    char *save;
    for (char *s = strtok_r(names, " \t\r\n", &save); s; s = strtok_r(NULL, " \t\r\n", &save)) {
        if (!strcmp(s, "tailscale"))
            continue;
        if (count == 33) {
            errno = EOVERFLOW;
            return -1;
        }
        args[count++] = s;
    }
    out[0] = 0;
    if (count == 2)
        return 0;
    struct dns_os_base_text base = {.text = out, .cap = cap};
    base.drop_service = 1;
    struct proc_command cmd = {.argv = args, .visit = dns_os_base_line, .visit_ctx = &base};
    r = proc_command_run(&cmd, NULL, 0);
    if (r == 2) {
        out[0] = 0;
        return 0;
    }
    if (r) {
        if (r > 0)
            errno = EIO;
        return -1;
    }
    return (int)base.used;
}

int dns_os_resolvconf_base(enum dns_os_mode mode, char *out, size_t cap)
{
    return mode == DNS_OS_DEBIAN ? debian_base(out, cap) : openresolv_base(out, cap);
}
