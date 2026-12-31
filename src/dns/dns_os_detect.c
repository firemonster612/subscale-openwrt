/* Which manager owns /etc/resolv.conf: owner comments, the resolvconf flavor, and
 * systemd-resolved's stub or NSS use. Ported from Tailscale net/dns, Copyright (c) Tailscale Inc &
 * contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/feature.h"
#include "base/lit.h"
#include "base/proc.h"
#include "dns/dns_os_internal.h"
#include "dns/dns_resolvconf.h"
#include <errno.h>
#include <string.h>

/* Owner comments count only before the first non-comment line. */
static int resolv_owner(void *ctx, char *line, int newline)
{
    enum dns_os_mode *owner = ctx;
    char *s = line + strspn(line, " \t\r\v\f");
    if (!newline || !*s)
        return 0;
    if (*s != '#')
        return 1;
    if (strstr(s, "systemd-resolved"))
        *owner = DNS_OS_RESOLVED;
    else if (strstr(s, "NetworkManager"))
        *owner = UTS_HAS_NETWORKMANAGER ? DNS_OS_NETWORKMANAGER : DNS_OS_RESOLVED;
    else if (strstr(s, "resolvconf"))
        *owner = DNS_OS_OPENRESOLV;
    return 0;
}

/* exec.LookPath precedes the version command in the reference. A present
 * program exiting 127 is still openresolv, not "missing". */
static int resolvconf_flavor(enum dns_os_mode *mode)
{
    char *scratch = dns_os_scratch;
    if (!dns_os_find_command("resolvconf", scratch, DNS_OS_CONF_CAP)) {
        *mode = DNS_OS_DIRECT;
        return 0;
    }
    static char *const args[] = {"resolvconf", "--version", NULL};
    struct proc_command cmd = {.argv = args, .combined = 1};
    int status = proc_command_run(&cmd, scratch, DNS_OS_CONF_CAP);
    if (status < 0)
        return -1;
    if (status == 99 || !strncmp(scratch, LIT("Debian resolvconf")))
        *mode = DNS_OS_DEBIAN;
    return 0;
}

/* Whether nsswitch.conf's hosts line consults resolve before dns. */
static int nss_uses_resolved(void)
{
    char *scratch = dns_os_scratch;
    if (dns_os_read_file("/etc/nsswitch.conf", scratch, DNS_OS_CONF_CAP) < 0)
        return 0;
    char *lines;
    for (char *line = strtok_r(scratch, "\n", &lines); line; line = strtok_r(NULL, "\n", &lines)) {
        char *fields;
        char *field = strtok_r(line, " \t\r\v\f", &fields);
        if (!field || strcmp(field, "hosts:") != 0)
            continue;
        while ((field = strtok_r(NULL, " \t\r\v\f", &fields))) {
            if (!strcmp(field, "dns"))
                return 0;
            if (!strcmp(field, "resolve"))
                return 1;
        }
    }
    return 0;
}

struct stub_probe {
    int stub, other;
};

static int check_stub(void *ctx, const char *value, const struct dns_resolvconf_server *server)
{
    struct stub_probe *p = ctx;
    if (server) {
        if (!strcmp(value, "127.0.0.53"))
            p->stub = 1;
        else
            p->other = 1;
    }
    return 0;
}

static int stub_line(void *ctx, char *line, int newline)
{
    (void)newline;
    return dns_resolvconf_parse_line(line, check_stub, ctx);
}

/* With D-Bus unavailable Go still selects resolved if NSS or every nameserver
 * uses it. It never silently writes over that setup. */
static int resolved_flavor(enum dns_os_mode *mode)
{
    struct stub_probe p = {0};
    if (dns_os_file_lines(DNS_OS_RESOLV_CONF, stub_line, &p, NULL))
        return -1;
    if (!nss_uses_resolved() && (!p.stub || p.other))
        *mode = DNS_OS_DIRECT;
    return 0;
}

int dns_os_detect(enum dns_os_mode *mode, int *nm_incompatible)
{
    enum dns_os_mode owner = DNS_OS_DIRECT;
    if (dns_os_file_lines(DNS_OS_RESOLV_CONF, resolv_owner, &owner, NULL) && errno != ENOENT)
        return -1;
    if (owner == DNS_OS_OPENRESOLV && resolvconf_flavor(&owner))
        return -1;
    int nm = UTS_HAS_NETWORKMANAGER && owner == DNS_OS_NETWORKMANAGER;
    if (nm)
        owner = DNS_OS_RESOLVED;
    if (owner == DNS_OS_RESOLVED && resolved_flavor(&owner))
        return -1;
    int incompatible = nm && owner == DNS_OS_RESOLVED ? dns_os_nm_incompatible() : 0;
    if (incompatible < 0) {
        errno = -incompatible;
        return -1;
    }
    *nm_incompatible = incompatible;
    *mode = owner;
    return 0;
}
