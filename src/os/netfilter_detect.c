/* Select linuxfw's runner using the pinned detector's probes and precedence.
 * Ported from Tailscale util/linuxfw/detector.go and nftables.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/ascii.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/log.h"
#include "base/netlink.h"
#include "os/netfilter.h"
#include "os/netfilter_internal.h"
#include "os/netfilter_nft_internal.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

/* The probes for detection; a build without iptables (ts_omit_iptables) needs none. */
static void count_iptables(const char *line, bool stderr_line, void *ctx)
{
    if (stderr_line)
        return;
    int *count = ctx;
    while (ascii_is_blank((unsigned char)*line) || *line == '\r')
        line++;
    if (!strncmp(line, LIT("-A")))
        *count = 1;
}

static int iptables_count(int *count, int status[2])
{
    int v4 = 0, v6 = 0;
    int a = netfilter_exec(ARGS(netfilter_tools[NETFILTER_IPV4], "-S"), count_iptables, &v4);
    int b = netfilter_exec(ARGS(netfilter_tools[NETFILTER_IPV6], "-S"), count_iptables, &v6);
    status[0] = a;
    status[1] = b;
    *count = a && b ? 0 : (a ? 0 : v4) + (b ? 0 : v6);
    if (!a || !b)
        return 0;
    return a == -ENOENT || b == -ENOENT ? ENOENT : EIO;
}

static int probe_error(char out[80], const char *tool, int status)
{
    if (status == -ENOENT)
        netfilter_not_found(out, 80, tool);
    else if (status > 0)
        fmt(out, 80, "exit status %d", status);
    else
        return 0;
    return 1;
}

static void log_iptables_error(const int status[2])
{
    char v4[80], v6[80];
    if (probe_error(v4, "iptables", status[0]) && probe_error(v6, "ip6tables", status[1]))
        log_printf("router: detect iptables rule: firewall mode \"iptables\" not supported: "
                   "iptables command run fail: %s\n%s",
                   v4, v6);
}

static int dummy(int fd, unsigned family)
{
    static const char table[] = "ts-test-nat", chain[] = "ts-test-postrouting";
    netfilter_nft_message(NFT_MSG_NEWTABLE, NLM_F_ACK | NLM_F_CREATE, family, table);
    int error = netfilter_nft_exchange(fd);
    if (error)
        return error;
    /* A NAT postrouting chain at the source-NAT priority. */
    static const struct netfilter_nft_base postrouting = {"nat", NF_INET_POST_ROUTING, 100};
    netfilter_nft_chain_message(NLM_F_ACK | NLM_F_CREATE, family, table, chain, &postrouting);
    error = netfilter_nft_exchange(fd);
    if (!error) {
        netfilter_nft_message(NFT_MSG_DELCHAIN, NLM_F_ACK, family, table);
        netlink_attr(NFTA_CHAIN_NAME, chain, sizeof chain);
        error = netfilter_nft_exchange(fd);
    }
    netfilter_nft_message(NFT_MSG_DELTABLE, NLM_F_ACK, family, table);
    int cleanup = netfilter_nft_exchange(fd);
    return error ? error : cleanup;
}

static int count_nft(struct nlmsghdr *h, void *ctx)
{
    int *count = ctx;
    if (h->nlmsg_type == NFT_TYPE(NFT_MSG_NEWRULE))
        *count = 1;
    return 0;
}

static int nft_count(bool ipv6, int *count)
{
    int fd;
    int error = netlink_open_protocol(NETLINK_NETFILTER, &fd);
    if (error)
        return error;
    error = dummy(fd, AF_INET);
    if (!error && ipv6)
        error = dummy(fd, AF_INET6);
    if (!error) {
        netfilter_nft_message(NFT_MSG_GETRULE, NLM_F_DUMP, AF_UNSPEC, NULL);
        error = netlink_exchange(fd, count_nft, count);
    }
    close(fd);
    return error;
}

/* Keep distro precedence: a vendor marker can precede gokrazy or JetKVM. */
static bool force_nft(void)
{
    static const char *const earlier[] = {"/usr/local/bin/freenas-debug",
                                          "/usr/bin/ubnt-device-info",
                                          "/opt/google/cros-containers/bin/garcon",
                                          "/etc/debian_version",
                                          "/etc/arch-release",
                                          "/etc/openwrt_version",
                                          "/run/current-system/sw/bin/nixos-version",
                                          "/etc/config/uLinux.conf"};
    struct stat st;
    if (!stat("/usr/syno", &st) && S_ISDIR(st.st_mode))
        return false;
    for (size_t i = 0; i < sizeof earlier / sizeof *earlier; i++)
        if (!access(earlier[i], F_OK))
            return false;
    if (!stat("/gokrazy", &st) && S_ISDIR(st.st_mode))
        return true;
#if defined(__arm__)
    static const char *const later[] = {"/usr/local/wdmcserver/bin/wdmc.xml",
                                        "/usr/sbin/wd_crontab.sh", "/etc/unraid-version",
                                        "/etc/alpine-release"};
    for (size_t i = 0; i < sizeof later / sizeof *later; i++)
        if (!access(later[i], F_OK))
            return false;
    char model[32];
    int fd = open("/sys/firmware/devicetree/base/model", O_RDONLY | O_CLOEXEC);
    ssize_t n = fd < 0 ? -1 : read(fd, model, sizeof model);
    if (fd >= 0)
        close(fd);
    if (n < 0 || (size_t)n == sizeof model)
        return false;
    size_t first = 0;
    while (first < (size_t)n && strchr("\r\n\t ", model[first]))
        first++;
    while (n > (ssize_t)first && strchr("\r\n\t ", model[n - 1]))
        n--;
    return n - (ssize_t)first == 6 && !memcmp(model + first, LIT("JetKVM"));
#else
    return false;
#endif
}

int netfilter_detect(const char *hint, int ipv6)
{
    if (force_nft())
        return NETFILTER_NFTABLES;
    const char *mode = getenv("TS_DEBUG_FIREWALL_MODE");
    if (!mode || !*mode)
        mode = hint ? hint : "";
    /* Without iptables, only a forced iptables mode asks for it; auto and the default pick
     * nftables. */
    if (!UTS_HAS_IPTABLES)
        return !strcmp(mode, "iptables") ? NETFILTER_IPTABLES : NETFILTER_NFTABLES;
    int ipt = 0, nft = 0, status[2];
    if (!*mode && iptables_count(&ipt, status) == ENOENT)
        mode = "nftables";
    if (!strcmp(mode, "auto")) {
        if (iptables_count(&ipt, status))
            log_iptables_error(status);
        int nft_error = nft_count(ipv6, &nft);
        if (nft > 0 && !ipt)
            return NETFILTER_NFTABLES;
        if (ipt > 0 && !nft)
            return NETFILTER_IPTABLES;
        return !nft_error ? NETFILTER_NFTABLES : NETFILTER_IPTABLES;
    }
    return !strcmp(mode, "nftables") ? NETFILTER_NFTABLES : NETFILTER_IPTABLES;
}
