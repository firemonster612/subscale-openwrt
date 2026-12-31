/* Own firewall mode transitions and incremental address/port reconciliation.
 * Rules and mode transitions ported from Tailscale util/linuxfw and osrouter.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "os/netfilter.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/log.h"
#include "base/netaddr.h"
#include "base/parse.h"
#include "os/netfilter_internal.h"
#include "os/netfilter_nft_internal.h"
#include "os/netfilter_state_internal.h"
#include "os/os_change_internal.h"
#include "prefs/netfilter_mode.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

struct netfilter_state netfilter_fw;
const char *const netfilter_tools[NETFILTER_FAMILIES] = {"iptables", "ip6tables"};
const struct netfilter_chain_info netfilter_chains[NETFILTER_CHAINS] = {
    [NETFILTER_INPUT] = {"ts-input", "INPUT", "filter", NF_INET_LOCAL_IN, 0},
    [NETFILTER_FORWARD] = {"ts-forward", "FORWARD", "filter", NF_INET_FORWARD, 0},
    [NETFILTER_POSTROUTING] = {"ts-postrouting", "POSTROUTING", "nat", NF_INET_POST_ROUTING, 100},
};

void netfilter_not_found(char *out, size_t cap, const char *tool)
{
    fmt(out, cap, "exec: \"%s\": executable file not found in $PATH", tool);
}

const char *netfilter_error_text(int err, char out[NETFILTER_ERROR_TEXT_MAX])
{
    if (err == ENOENT) { /* linuxfw.New looks for iptables first */
        netfilter_not_found(out, NETFILTER_ERROR_TEXT_MAX, netfilter_tools[NETFILTER_IPV4]);
        return out;
    }
    if (err == ENOTSUP) /* linuxfw.New in a build without iptables */
        return "iptables disabled in build";
    return go_errno_text(err);
}

/* One run of decimal digits at s, as go-iptables' version pattern takes it: the value, and
 * the character after it. NULL without digits or past 64 bits. */
static const char *version_part(const char *s, uint64_t *value)
{
    size_t n = strspn(s, "0123456789");
    return n && !parse_u64(s, n, 10, value) ? s + n : NULL;
}

static void version_line(const char *line, bool stderr_line, void *ctx)
{
    if (stderr_line)
        return;
    enum netfilter_family f = *(enum netfilter_family *)ctx;
    const char *v = strchr(line, 'v');
    uint64_t major, minor, patch;
    const char *s = v ? version_part(v + 1, &major) : NULL;
    if (!s || *s != '.')
        return;
    s = version_part(s + 1, &minor);
    if (!s || *s != '.' || !version_part(s + 1, &patch))
        return;
    netfilter_fw.check[f] = major > 1 || (major == 1 && (minor > 4 || (minor == 4 && patch >= 11)));
    netfilter_fw.wait[f] = major > 1 || (major == 1 && (minor > 4 || (minor == 4 && patch >= 20)));
}

static bool ipv6_nat_available(void)
{
    if (!netfilter_rules_ipt(NETFILTER_IPV6, "nat", "-S", NULL, NULL, NULL))
        return true;

    int fd = open("/proc/net/ip6_tables_names", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    /* Xtables has at most the filter, nat, mangle, raw and security table names. */
    char names[64];
    ssize_t n = read(fd, names, sizeof names - 1);
    close(fd);
    if (n < 0)
        return false;
    names[n] = 0;
    if (strstr(names, "nat\n")) {
        log_printf("[unexpected] listing nat chains failed, but /proc/net/ip6_tables_name reports "
                   "a nat table existing");
        return true;
    }
    if (netfilter_exec(ARGS("modprobe", "ip6table_nat"), NULL, NULL))
        return false;
    log_printf("[unexpected] listing nat chains failed, but modprobe ip6table_nat succeeded");
    return true;
}

static int initialize(const char *hint)
{
    int kind = netfilter_detect(hint, netfilter_fw.ipv6);
    /* linuxfw.New: a forced iptables mode fails, as "iptables disabled in build". */
    if (!UTS_HAS_IPTABLES && kind == NETFILTER_IPTABLES)
        return ENOTSUP;
    netfilter_fw.nft = kind == NETFILTER_NFTABLES;
    netfilter_fw.tunnel6 = false;
    if (NETFILTER_NFT) {
        netfilter_fw.tunnel6 = netfilter_fw.filter6 = netfilter_fw.nat6 = netfilter_fw.ipv6;
        netfilter_fw.initialized = true;
        fmt_copy(netfilter_fw.hint, sizeof netfilter_fw.hint, hint);
        return 0;
    }
    netfilter_fw.filter6 = netfilter_fw.nat6 = false;
    for (enum netfilter_family f = NETFILTER_IPV4; f < NETFILTER_FAMILIES; f++) {
        if (f == NETFILTER_IPV6 && !netfilter_fw.ipv6)
            break;
        int status = netfilter_exec(ARGS(netfilter_tools[f], "--version"), version_line, &f);
        if (status && f == NETFILTER_IPV6 && status == -ENOENT)
            break;
        if (status)
            return status < 0 ? -status : EIO;
        if (f == NETFILTER_IPV4)
            continue;
        netfilter_fw.tunnel6 = true;
        netfilter_fw.filter6 = !netfilter_rules_ipt(f, "filter", "-S", NULL, NULL, NULL);
        netfilter_fw.nat6 = ipv6_nat_available();
    }
    netfilter_fw.initialized = true;
    fmt_copy(netfilter_fw.hint, sizeof netfilter_fw.hint, hint);
    return 0;
}

/* linuxfw's IPTablesCleanUp, then NfTablesCleanUp: iptables-nft can already have removed
 * nftables chains, so the second finds less and logs less. */
void netfilter_cleanup(void)
{
    for (enum netfilter_family f = NETFILTER_IPV4; UTS_HAS_IPTABLES && f < NETFILTER_FAMILIES;
         f++) {
        int status = netfilter_exec(ARGS(netfilter_tools[f], "--version"), version_line, &f);
        /* As linuxfw's ipTablesCleanUp logs go-iptables New's failure. */
        if (status == -ENOENT) {
            char text[NETFILTER_ERROR_TEXT_MAX];
            netfilter_not_found(text, sizeof text, netfilter_tools[f]);
            log_printf("linuxfw: clear %s: %s", netfilter_tools[f], text);
        }
        if (status)
            continue;
        for (enum netfilter_chain c = 0; c < NETFILTER_CHAINS; c++) {
            const struct netfilter_chain_info *chain = &netfilter_chains[c];
            int error = RUN(f, chain->table, "-D", chain->parent, "-j", chain->name);
            if (error && error != ENOENT)
                log_printf("netfilter: removing %s hook: %s", chain->parent, go_errno_text(error));
        }
        for (enum netfilter_chain c = 0; c < NETFILTER_CHAINS; c++) {
            const struct netfilter_chain_info *chain = &netfilter_chains[c];
            int error = netfilter_rules_clear(f, c);
            if (!error)
                error = netfilter_rules_ipt(f, chain->table, "-X", chain->name, NULL, NULL);
            if (error)
                log_printf("netfilter: removing %s: %s", chain->name, go_errno_text(error));
        }
    }
    netfilter_nft_cleanup();
}

int netfilter_init(const char *tun, int ipv6)
{
    memset(&netfilter_fw, 0, sizeof netfilter_fw);
    fmt_copy(netfilter_fw.tun, sizeof netfilter_fw.tun, tun);
    netfilter_fw.ipv6 = ipv6;
    return initialize("");
}

int netfilter_ipv6_available(void)
{
    return netfilter_fw.initialized && netfilter_fw.tunnel6;
}

static int ports(void);
void netfilter_ports(uint16_t v4, uint16_t v6)
{
    netfilter_fw.port[NETFILTER_IPV4] = v4;
    netfilter_fw.port[NETFILTER_IPV6] = v6;
    if (netfilter_fw.ready && netfilter_fw.mode) {
        int error = ports();
        if (error)
            log_printf("netfilter: updating UDP ports: %s", go_errno_text(error));
    }
}

/* Keep the first of several errors: the reference joins every step's error and carries on. */
static void keep_first(int *first, int error)
{
    if (!*first)
        *first = error;
}

static bool has_address(const struct netprefix *list, size_t n, const struct netprefix *p)
{
    for (size_t i = 0; i < n; i++)
        if (prefix_equal(list + i, p))
            return true;
    return false;
}

int netfilter_close(void)
{
    /* As the reference, a failed connmark delete is only logged, so the hooks and chains
     * that send traffic through ts-* still go. */
    int error = netfilter_fw.initialized && netfilter_fw.connmark != NETFILTER_CONNMARK_OFF
        ? netfilter_rules_connmark(OS_DELETE)
        : 0;
    if (error)
        log_printf("router: warning: failed to delete connmark rules: %s", go_errno_text(error));
    netfilter_fw.connmark = NETFILTER_CONNMARK_OFF;
    if (netfilter_fw.mode == NETFILTER_ON) {
        error = netfilter_rules_hooks(OS_DELETE);
        if (error)
            return error;
    }
    if (netfilter_fw.mode) {
        netfilter_fw.ready = false;
        error = netfilter_rules_all_chains(OS_DELETE);
        if (error)
            return error;
    }
    netfilter_fw.mode = NETFILTER_OFF;
    netfilter_fw.ready = false;
    memset(&netfilter_fw.installed, 0, sizeof netfilter_fw.installed);
    return 0;
}

/* The nftables rule accepting magicsock's UDP port for family f. */
static int port_rule(enum netfilter_family f, uint16_t port, enum netfilter_nft_op op)
{
    struct netfilter_nft_rule r = {
        .family = netfilter_family_af(f), .kind = NFT_PORT, .tun = netfilter_fw.tun, .port = port};
    return netfilter_nft_rule(&r, op);
}

static int ports(void)
{
    int error;
    for (enum netfilter_family f = NETFILTER_IPV4; f < NETFILTER_FAMILIES; f++) {
        if (!netfilter_rules_available(f, NETFILTER_INPUT) ||
            netfilter_fw.installed.port[f] == netfilter_fw.port[f])
            continue;
        char text[8];
        if (NETFILTER_NFT) {
            uint16_t installed = netfilter_fw.installed.port[f], current = netfilter_fw.port[f];
            error = installed ? port_rule(f, installed, NFT_DELETE) : 0;
            if (!error && current)
                error = port_rule(f, current, NFT_APPEND);
            if (error)
                return error;
            netfilter_fw.installed.port[f] = current;
            continue;
        }
        if (netfilter_fw.installed.port[f]) {
            fmt(text, sizeof text, "%u", (unsigned)netfilter_fw.installed.port[f]);
            error = RUN_IN(f, "-D", NETFILTER_INPUT, "-p", "udp", "--dport", text, "-j", "ACCEPT");
            if (error)
                return error;
            netfilter_fw.installed.port[f] = 0;
        }
        if (netfilter_fw.port[f]) {
            fmt(text, sizeof text, "%u", (unsigned)netfilter_fw.port[f]);
            error = RUN_IN(f, "-A", NETFILTER_INPUT, "-p", "udp", "--dport", text, "-j", "ACCEPT");
            if (error)
                return error;
        }
        netfilter_fw.installed.port[f] = netfilter_fw.port[f];
    }
    return 0;
}

static int addresses(const struct netprefix *local_addrs, size_t count)
{
    struct netfilter_installed *in = &netfilter_fw.installed;
    int error;
    for (size_t i = 0; i < count; i++) {
        if (has_address(in->addrs, in->naddrs, local_addrs + i))
            continue;
        if (in->naddrs == sizeof in->addrs / sizeof *in->addrs)
            return E2BIG;
        error = netfilter_rules_loopback(OS_ADD, local_addrs + i);
        if (error)
            return error;
        in->addrs[in->naddrs++] = local_addrs[i];
    }
    for (size_t i = 0; i < in->naddrs;) {
        if (has_address(local_addrs, count, in->addrs + i)) {
            i++;
            continue;
        }
        error = netfilter_rules_loopback(OS_DELETE, in->addrs + i);
        if (error)
            return error;
        memmove(in->addrs + i, in->addrs + i + 1, (--in->naddrs - i) * sizeof *in->addrs);
    }
    return 0;
}

static int cgnat_rule(enum netfilter_nft_kind rule, enum os_change change)
{
    bool add = change == OS_ADD;
    if (NETFILTER_NFT)
        return netfilter_rules_nft_rule_run(NETFILTER_IPV4, rule, add ? NFT_APPEND : NFT_DELETE,
                                            NULL);
    struct netprefix range = netfilter_cgnat_range(rule == NFT_CHROME);
    char text[NETADDR_PREFIX_TEXT_MAX];
    prefix_format(&range, text, sizeof text);
    return RUN_IN(NETFILTER_IPV4, add ? "-A" : "-D", NETFILTER_INPUT, "!", "-i", netfilter_fw.tun,
                  "-s", text, "-j", rule == NFT_CGNAT ? "DROP" : "RETURN");
}

static int cgnat(bool return_incoming)
{
    /* Remove the previous mode before adding the desired rules in order. */
    for (enum os_change change = OS_DELETE; change <= OS_ADD; change++)
        for (enum netfilter_nft_kind rule = NFT_CHROME; rule <= NFT_CGNAT_RETURN; rule++) {
            bool want = (rule == NFT_CGNAT_RETURN) == return_incoming;
            bool *installed = &netfilter_fw.installed.cgnat[rule - NFT_CHROME];
            if (want != (change == OS_ADD) || want == *installed)
                continue;
            int error = cgnat_rule(rule, change);
            if (error && (want || error != ENOENT))
                return error;
            *installed = want;
        }
    return 0;
}

static void enable_src_valid_mark(void)
{
    const char *path = "/proc/sys/net/ipv4/conf/all/src_valid_mark";
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    int error = fd < 0 ? errno : 0;
    if (fd >= 0) {
        ssize_t n = write(fd, "1", 1);
        if (n < 0)
            error = errno;
        else if (n != 1)
            error = EIO;
        close(fd);
    }
    if (error)
        log_printf("router: warning: failed to enable src_valid_mark: "
                   "sysctl(net.ipv4.conf.all.src_valid_mark=1): %s %s: %s",
                   fd < 0 ? "open" : "write", path, go_errno_text(error));
}

/* Reconcile SNAT, stateful filtering and connmark, then the CGNAT rule. As the reference's
 * linuxRouter.Set, a failed step does not skip the rest: above all, the CGNAT anti-spoofing
 * DROP rule is installed even when a connmark or SNAT rule cannot be. */
static int options(const struct netfilter_prefs *cfg)
{
    int first = 0;
    for (enum netfilter_family f = NETFILTER_IPV4; f < NETFILTER_FAMILIES; f++) {
        if (netfilter_rules_available(f, NETFILTER_POSTROUTING) &&
            netfilter_fw.installed.snat[f] != cfg->snat_subnet_routes) {
            int error = NETFILTER_NFT
                ? netfilter_rules_nft_rule_run(
                      f, NFT_SNAT, cfg->snat_subnet_routes ? NFT_APPEND : NFT_DELETE, NULL)
                : RUN_IN(f, cfg->snat_subnet_routes ? "-A" : "-D", NETFILTER_POSTROUTING, "-m",
                         "mark", "--mark", NETFILTER_MARK_TEXT, "-j", "MASQUERADE");
            keep_first(&first, error);
            if (!error)
                netfilter_fw.installed.snat[f] = cfg->snat_subnet_routes;
        }
        if (netfilter_rules_available(f, NETFILTER_INPUT) &&
            netfilter_fw.installed.stateful[f] != cfg->stateful_filtering) {
            int error = netfilter_rules_stateful(f, cfg->stateful_filtering ? OS_ADD : OS_DELETE);
            keep_first(&first, error);
            if (!error) {
                netfilter_fw.installed.stateful[f] = cfg->stateful_filtering;
                if (NETFILTER_NFT)
                    netfilter_fw.installed.stateful[NETFILTER_IPV6] = cfg->stateful_filtering;
            }
        }
    }
    bool on = netfilter_fw.mode == NETFILTER_ON;
    enum netfilter_connmark want = on ? NETFILTER_CONNMARK_ON : NETFILTER_CONNMARK_OFF;
    if (netfilter_fw.connmark != want) {
        if (on && !NETFILTER_NFT)
            netfilter_fw.connmark = NETFILTER_CONNMARK_ATTEMPTED;
        int error = netfilter_rules_connmark(on ? OS_ADD : OS_DELETE);
        if (on)
            enable_src_valid_mark();
        keep_first(&first, error);
        if (!error)
            netfilter_fw.connmark = want;
    }
    keep_first(&first, cgnat(cfg->remove_cgnat_drop_rule));
    return first;
}

int netfilter_set(const struct netfilter_prefs *prefs, const struct netprefix *local_addrs,
                  size_t count)
{
    /* The mode comes from the prefs file's integer. */
    if ((unsigned)prefs->mode > NETFILTER_ON)
        return EINVAL;
    const char *hint = prefs->kind;
    if (!memchr(hint, 0, sizeof prefs->kind))
        return EINVAL;
    int error;
    if (netfilter_fw.initialized && strcmp(hint, netfilter_fw.hint) != 0) {
        error = netfilter_close();
        if (error)
            return error;
        netfilter_fw.initialized = false;
    }
    if (!netfilter_fw.initialized) {
        error = initialize(hint);
        if (error)
            return error;
    }
    if (prefs->mode == NETFILTER_OFF)
        return netfilter_close();
    bool reprocess = !netfilter_fw.mode ||
        (netfilter_fw.mode == NETFILTER_NODIVERT && prefs->mode == NETFILTER_ON);
    bool from_off = !netfilter_fw.mode;
    if (reprocess || !netfilter_fw.ready) {
        netfilter_fw.ready = false;
        /* Record partial setup so Close can remove chains after any failed rule. */
        netfilter_fw.mode = NETFILTER_NODIVERT;
        error = netfilter_rules_all_chains(OS_ADD);
        if (error)
            return error;
        if (prefs->mode == NETFILTER_ON) {
            netfilter_fw.mode = NETFILTER_ON;
            error = netfilter_rules_hooks(OS_ADD);
            if (error)
                return error;
        }
        error = netfilter_rules_base();
        if (error)
            return error;
        /* The pinned router flushes nodivert chains on promotion to on, but
         * retains its magicsock-port cache and does not re-add those rules. */
        uint16_t port[NETFILTER_FAMILIES];
        memcpy(port, netfilter_fw.installed.port, sizeof port);
        memset(&netfilter_fw.installed, 0, sizeof netfilter_fw.installed);
        if (!from_off)
            memcpy(netfilter_fw.installed.port, port, sizeof port);
        netfilter_fw.ready = true;
    } else if (netfilter_fw.mode == NETFILTER_ON && prefs->mode == NETFILTER_NODIVERT) {
        error = netfilter_rules_hooks(OS_DELETE);
        if (error)
            return error;
    }
    netfilter_fw.mode = prefs->mode;
    error = ports();
    keep_first(&error, addresses(local_addrs, count));
    keep_first(&error, options(prefs));
    return error;
}
