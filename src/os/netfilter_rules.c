/* Apply firewall rule operations through the selected nftables or iptables backend.
 * Rules and mode transitions ported from Tailscale util/linuxfw and osrouter.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "base/netaddr.h"
#include "base/netlink.h"
#include "os/netfilter_internal.h"
#include "os/netfilter_nft_internal.h"
#include "os/netfilter_state_internal.h"
#include "os/os_change_internal.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <unistd.h>

struct output {
    const char *match;
    int line, position, status;
    bool missing;
};
static void inspect(const char *line, bool stderr_line, void *ctx)
{
    struct output *out = ctx;
    if (!stderr_line) {
        if (out->match && !strcmp(out->match, line))
            out->position = out->line;
        out->line++;
        return;
    }
    /* go-iptables Error.IsNotExist's messages. */
    if (strstr(line, "No chain/target/match") || strstr(line, "Bad rule") ||
        strstr(line, "does a matching rule exist") || strstr(line, "No such file or directory") ||
        strstr(line, "does not exist"))
        out->missing = true;
}

/* Construct exactly go-iptables' argument ordering; --wait is last. Old
 * iptables uses the same file lock instead, never a shell or lock subprocess. */
int netfilter_rules_ipt(enum netfilter_family f, const char *table, const char *op,
                        const char *chain, const char *const *args, struct output *output)
{
    const char *argv[40] = {netfilter_tools[f], "-t", table, op};
    size_t n = 4;
    if (chain)
        argv[n++] = chain;
    for (size_t i = 0; args && args[i]; i++) {
        if (n >= 38)
            return E2BIG;
        argv[n++] = args[i];
    }
    int lock = -1;
    if (netfilter_fw.wait[f])
        argv[n++] = "--wait";
    else {
        lock = open("/var/run/xtables.lock", O_CREAT | O_CLOEXEC, 0600);
        if (lock < 0)
            return errno;
        if (flock(lock, LOCK_EX)) {
            int error = errno;
            close(lock);
            return error;
        }
    }
    argv[n] = NULL;
    struct output local = {0};
    if (!output)
        output = &local;
    int status = netfilter_exec(argv, inspect, output);
    if (lock >= 0)
        close(lock);
    output->status = status;
    if (!status)
        return 0;
    if (status < 0)
        return -status;
    /* As go-iptables, a not-exist message is ENOENT whatever the exit status: iptables-nft
     * exits 2 when deleting a jump to a missing chain. */
    if (output->missing)
        return ENOENT;
    if (status == 1)
        return EEXIST;
    if (status == 4)
        return EBUSY;
    return EINVAL;
}

static int exists(enum netfilter_family f, const char *table, const char *chain,
                  const char *const *args, bool *found)
{
    if (netfilter_fw.check[f]) {
        struct output out = {0};
        int error = netfilter_rules_ipt(f, table, "-C", chain, args, &out);
        *found = !error;
        /* go-iptables Exists: exit status 1 means absent, any other failure is an error. */
        return out.status == 1 ? 0 : error;
    }
    char match[512];
    size_t n = fmt(match, sizeof match, "-A %s", chain);
    for (size_t i = 0; args[i]; i++)
        n += fmt(match + n, sizeof match - n, " %s", args[i]);
    struct output out = {.match = match, .position = -1};
    int error = netfilter_rules_ipt(f, table, "-S", chain, NULL, &out);
    *found = out.position >= 0;
    return error;
}

int netfilter_rules_clear(enum netfilter_family f, enum netfilter_chain chain)
{
    const struct netfilter_chain_info *c = &netfilter_chains[chain];
    int error = netfilter_rules_ipt(f, c->table, "-N", c->name, NULL, NULL);
    if (error == EEXIST)
        error = netfilter_rules_ipt(f, c->table, "-F", c->name, NULL, NULL);
    return error;
}

bool netfilter_rules_available(enum netfilter_family f, enum netfilter_chain chain)
{
    return f == NETFILTER_IPV4 ||
        (chain == NETFILTER_POSTROUTING ? netfilter_fw.filter6 && netfilter_fw.nat6
                                        : netfilter_fw.filter6);
}

int netfilter_rules_nft_rule_run(enum netfilter_family f, enum netfilter_nft_kind kind,
                                 enum netfilter_nft_op op, const struct netprefix *addr)
{
    struct netfilter_nft_rule r = {
        .family = netfilter_family_af(f), .kind = kind, .tun = netfilter_fw.tun, .addr = addr};
    return netfilter_nft_rule(&r, op);
}

/* The filter table's chains, or with nat the nat table's. */
static enum netfilter_chain first_chain(unsigned nat)
{
    return nat ? NETFILTER_POSTROUTING : NETFILTER_INPUT;
}
static enum netfilter_chain last_chain(unsigned nat)
{
    return nat ? NETFILTER_POSTROUTING : NETFILTER_FORWARD;
}

static int teardown_chains(enum netfilter_teardown step)
{
    int first = 0;
    for (enum netfilter_chain c = 0; c < NETFILTER_CHAINS; c++)
        for (enum netfilter_family f = NETFILTER_IPV4; f < NETFILTER_FAMILIES; f++) {
            if (!netfilter_rules_available(f, c))
                continue;
            int error = NETFILTER_NFT ? netfilter_nft_teardown(netfilter_family_af(f), c, step)
                                      : netfilter_rules_ipt(f, netfilter_chains[c].table,
                                                            step == NETFILTER_DELETE ? "-X" : "-F",
                                                            netfilter_chains[c].name, NULL, NULL);
            if (!first && error != ENOENT)
                first = error;
        }
    return first;
}

int netfilter_rules_all_chains(enum os_change change)
{
    if (change == OS_DELETE) {
        int error = teardown_chains(NETFILTER_FLUSH);
        int deletion = teardown_chains(NETFILTER_DELETE);
        return error ? error : deletion;
    }
    if (NETFILTER_NFT) {
        int error = netfilter_nft_chains(AF_INET);
        return error || !netfilter_fw.ipv6 ? error : netfilter_nft_chains(AF_INET6);
    }
    /* Filter for both families, then NAT for both, as getTables/getNATTables. */
    for (unsigned nat = 0; nat < 2; nat++)
        for (enum netfilter_family f = NETFILTER_IPV4; f < NETFILTER_FAMILIES; f++)
            for (enum netfilter_chain c = first_chain(nat); c <= last_chain(nat); c++) {
                if (!netfilter_rules_available(f, c))
                    continue;
                int error = netfilter_rules_clear(f, c);
                if (error)
                    return error;
            }
    return 0;
}

int netfilter_rules_hooks(enum os_change change)
{
    bool add = change == OS_ADD;
    /* nftables commits hooks per family; preserve its partial progress on error. */
    for (unsigned first = 0; first < 2; first++)
        for (unsigned second = 0; second < 2; second++) {
            unsigned nat = NETFILTER_NFT ? second : first;
            enum netfilter_family f = NETFILTER_NFT ? first : second;
            for (enum netfilter_chain c = first_chain(nat); c <= last_chain(nat); c++) {
                if (!netfilter_rules_available(f, c))
                    continue;
                if (NETFILTER_NFT) {
                    int error = netfilter_rules_nft_rule_run(f, netfilter_nft_hook(c),
                                                             add ? NFT_INSERT : NFT_DELETE, NULL);
                    if (error)
                        return error;
                    continue;
                }
                const struct netfilter_chain_info *chain = &netfilter_chains[c];
                int error;
                if (!add) {
                    error = RUN(f, chain->table, "-D", chain->parent, "-j", chain->name);
                    if (error == ENOENT)
                        error = 0;
                } else {
                    bool found;
                    error = exists(f, chain->table, chain->parent, ARGS("-j", chain->name), &found);
                    if (!error && !found)
                        error = RUN(f, chain->table, "-I", chain->parent, "1", "-j", chain->name);
                }
                if (error)
                    return error;
            }
        }
    return 0;
}

int netfilter_rules_base(void)
{
    for (enum netfilter_family f = NETFILTER_IPV4; f < NETFILTER_FAMILIES; f++) {
        if (!netfilter_rules_available(f, NETFILTER_INPUT))
            continue;
        if (NETFILTER_NFT) {
            for (enum netfilter_nft_kind k = NFT_INPUT; k <= NFT_FORWARD; k++) {
                if (f == NETFILTER_IPV6 && k == NFT_CGNAT_FORWARD)
                    continue;
                int error = netfilter_rules_nft_rule_run(f, k, NFT_APPEND, NULL);
                if (error)
                    return error;
            }
            continue;
        }
        int error = RUN_IN(f, "-A", NETFILTER_INPUT, "-i", netfilter_fw.tun, "-j", "ACCEPT");
        if (!error)
            error = RUN_IN(f, "-A", NETFILTER_FORWARD, "-i", netfilter_fw.tun, "-j", "MARK",
                           "--set-mark", NETFILTER_MARK_TEXT);
        if (!error)
            error = RUN_IN(f, "-A", NETFILTER_FORWARD, "-m", "mark", "--mark", NETFILTER_MARK_TEXT,
                           "-j", "ACCEPT");
        if (!error && f == NETFILTER_IPV4) {
            struct netprefix cgnat = netfilter_cgnat_range(false);
            char text[NETADDR_PREFIX_TEXT_MAX];
            prefix_format(&cgnat, text, sizeof text);
            error = RUN_IN(f, "-A", NETFILTER_FORWARD, "-o", netfilter_fw.tun, "-s", text, "-j",
                           "DROP");
        }
        if (!error)
            error = RUN_IN(f, "-A", NETFILTER_FORWARD, "-o", netfilter_fw.tun, "-j", "ACCEPT");
        if (error)
            return error;
    }
    return 0;
}

int netfilter_rules_loopback(enum os_change change, const struct netprefix *p)
{
    bool add = change == OS_ADD;
    enum netfilter_family f = p->family == AF_INET6 ? NETFILTER_IPV6 : NETFILTER_IPV4;
    if (!netfilter_rules_available(f, NETFILTER_INPUT))
        return 0;
    if (NETFILTER_NFT)
        return netfilter_rules_nft_rule_run(f, NFT_LOOPBACK, add ? NFT_INSERT : NFT_DELETE, p);
    struct netaddr addr = {.family = p->family};
    memcpy(addr.ip, p->ip, sizeof addr.ip);
    char text[NETADDR_TEXT_MAX];
    netaddr_format(&addr, text, sizeof text);
    if (!add) {
        bool found;
        int error = exists(f, netfilter_chains[NETFILTER_INPUT].table,
                           netfilter_chains[NETFILTER_INPUT].name,
                           ARGS("-i", "lo", "-s", text, "-j", "ACCEPT"), &found);
        if (error || !found)
            return error;
        return RUN_IN(f, "-D", NETFILTER_INPUT, "-i", "lo", "-s", text, "-j", "ACCEPT");
    }
    return RUN_IN(f, "-I", NETFILTER_INPUT, "1", "-i", "lo", "-s", text, "-j", "ACCEPT");
}

static int connmark(enum os_change change)
{
    bool add = change == OS_ADD;
    int first = 0;
    for (unsigned rule = 0; rule < 2; rule++)
        for (enum netfilter_family f = NETFILTER_IPV4; f < NETFILTER_FAMILIES; f++) {
            if (!netfilter_rules_available(f, NETFILTER_INPUT))
                continue;
            if (NETFILTER_NFT) {
                int error = add && !rule ? netfilter_nft_mangle(netfilter_family_af(f)) : 0;
                if (!error)
                    error = netfilter_rules_nft_rule_run(f, rule ? NFT_SAVE : NFT_RESTORE,
                                                         add ? NFT_ENSURE : NFT_DELETE, NULL);
                if (error)
                    return error;
                continue;
            }
            const char *chain = rule ? "OUTPUT" : "PREROUTING";
            const char *const *args =
                ARGS("-m", "conntrack", "--ctstate", rule ? "NEW" : "ESTABLISHED,RELATED", "-m",
                     rule ? "mark" : "connmark", "!", "--mark", NETFILTER_UNMARKED_TEXT, "-j",
                     "CONNMARK", rule ? "--save-mark" : "--restore-mark", "--nfmask",
                     NETFILTER_MASK_TEXT, "--ctmask", NETFILTER_MASK_TEXT);
            if (add) {
                bool found;
                int error = exists(f, "mangle", chain, args, &found);
                if (error)
                    return error;
                if (found)
                    continue;
            }
            const char *with_pos[24];
            size_t n = 0;
            if (add)
                with_pos[n++] = "1";
            for (size_t i = 0; args[i]; i++)
                with_pos[n++] = args[i];
            with_pos[n] = NULL;
            int error = netfilter_rules_ipt(f, "mangle", add ? "-I" : "-D", chain, with_pos, NULL);
            if (error && add)
                return error;
            if (!first && error != ENOENT)
                first = error;
        }
    return first;
}

int netfilter_rules_connmark(enum os_change change)
{
    if (!NETFILTER_NFT)
        return connmark(change);
    struct netlink_batch batch;
    netfilter_nft_begin(&batch);
    return netfilter_nft_commit(connmark(change));
}

int netfilter_rules_stateful(enum netfilter_family f, enum os_change change)
{
    bool add = change == OS_ADD;
    if (NETFILTER_NFT) {
        struct netlink_batch batch;
        netfilter_nft_begin(&batch);
        int error = 0;
        for (enum netfilter_family each = NETFILTER_IPV4;
             each <= (netfilter_fw.ipv6 ? NETFILTER_IPV6 : NETFILTER_IPV4) && !error; each++)
            error = netfilter_rules_nft_rule_run(each, NFT_STATEFUL, add ? NFT_INSERT : NFT_DELETE,
                                                 NULL);
        return netfilter_nft_commit(error);
    }
    const char *const *args = ARGS("-o", netfilter_fw.tun, "-m", "conntrack", "!", "--ctstate",
                                   "ESTABLISHED,RELATED", "-j", "DROP");
    const struct netfilter_chain_info *forward = &netfilter_chains[NETFILTER_FORWARD];
    if (!add)
        return netfilter_rules_ipt(f, forward->table, "-D", forward->name, args, NULL);
    char match[96];
    fmt(match, sizeof match, "-A %s -o %s -j ACCEPT", forward->name, netfilter_fw.tun);
    struct output out = {.match = match, .position = -1};
    int error = netfilter_rules_ipt(f, forward->table, "-S", forward->name, NULL, &out);
    if (error)
        return error;
    if (out.position < 1)
        return ENOENT;
    char pos[12];
    fmt(pos, sizeof pos, "%u", (unsigned)out.position);
    return RUN_IN(f, "-I", NETFILTER_FORWARD, pos, "-o", netfilter_fw.tun, "-m", "conntrack", "!",
                  "--ctstate", "ESTABLISHED,RELATED", "-j", "DROP");
}
