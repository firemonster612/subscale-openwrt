/* The ethtool check: per interface, in index order, the enabled features and warnings for
 * the AWS ENA allowance stats, through the SIOCETHTOOL calls github.com/safchain/ethtool
 * makes. The string and stat tables live in one mapping made for the check and unmapped
 * after it, so they never stay resident.
 * After doctor/ethtool, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/log.h"
#include "base/netlink.h"
#include "doctor/doctor.h"
#include "doctor/doctor_internal.h"
#include <errno.h>
#include <linux/ethtool.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

/* The kernel's string, stat and feature tables, laid out as the ioctls want them, and the
 * sorted feature names: 33 KiB + 8 KiB + 512 bytes + 8 KiB, mapped only while the check runs. */
struct tables {
    struct {
        uint32_t cmd, set, len;
        char names[DOCTOR_ETHTOOL_STRINGS_MAX][ETH_GSTRING_LEN];
    } strings;
    struct {
        uint32_t cmd, n;
        uint64_t value[DOCTOR_ETHTOOL_STRINGS_MAX];
    } stats;
    struct {
        uint32_t cmd, blocks;
        uint32_t block[DOCTOR_ETHTOOL_STRINGS_MAX / 32]
                      [4]; /* available, requested, active, never changed */
    } features;
    const char *enabled[DOCTOR_ETHTOOL_STRINGS_MAX]; /* the enabled features' names, sorted */
};

/* net.Interfaces: every link, in the kernel's index order. */
static int link_visit(struct nlmsghdr *h, void *ctx)
{
    struct doctor_interfaces *ifs = ctx;
    if (h->nlmsg_type != RTM_NEWLINK || h->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifinfomsg)) ||
        ifs->n >= DOCTOR_INTERFACES_MAX)
        return 0;
    size_t left;
    for (const struct rtattr *a = netlink_attrs(h, sizeof(struct ifinfomsg), &left);
         RTA_OK(a, left); a = RTA_NEXT(a, left))
        if (a->rta_type == IFLA_IFNAME && RTA_PAYLOAD(a) > 0) {
            size_t n = strnlen(RTA_DATA(a), RTA_PAYLOAD(a));
            if (n < IF_NAMESIZE && ifs->n < DOCTOR_INTERFACES_MAX) {
                memcpy(ifs->name[ifs->n], RTA_DATA(a), n);
                ifs->name[ifs->n++][n] = 0;
            }
        }
    return 0;
}

enum {
    ERROR_MAX = 96
};
/* One interface being checked, and room for an error the library words itself. */
struct probe {
    const struct doctor_log *log;
    int fd;
    const char *name;
    struct tables *t;
    char (*error)[ERROR_MAX];
};

static int ethtool(const struct probe *p, void *data)
{
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    memcpy(ifr.ifr_name, p->name, strnlen(p->name, IF_NAMESIZE - 1));
    ifr.ifr_data = data;
    return ioctl(p->fd, SIOCETHTOOL, &ifr) ? errno : 0;
}

/* getNames: a string set's names, read into t->strings; *n gets their count. Returns NULL,
 * or the error the library reports. */
static const char *names(const struct probe *p, unsigned set, uint32_t *n)
{
    struct tables *t = p->t;
    int e;
    if (set == ETH_SS_FEATURES) {
        struct {
            uint32_t cmd, reserved;
            uint64_t mask;
            uint32_t data[1];
        } info = {ETHTOOL_GSSET_INFO, 0, 1u << ETH_SS_FEATURES, {0}};
        e = ethtool(p, &info);
        if (e)
            return go_errno_text(e);
        *n = info.data[0];
        if (!*n)
            return NULL;
    }
    if (*n > DOCTOR_ETHTOOL_STRINGS_MAX) {
        fmt(*p->error, sizeof *p->error,
            "ethtool currently doesn't support more than %d entries, received %u",
            DOCTOR_ETHTOOL_STRINGS_MAX, *n);
        return *p->error;
    }
    t->strings.cmd = ETHTOOL_GSTRINGS;
    t->strings.set = set;
    t->strings.len = *n;
    e = ethtool(p, &t->strings);
    return e ? go_errno_text(e) : NULL;
}

/* Whether names[i] is the last of its feature name, the one Go's map keeps. */
static int last_feature(const struct tables *t, uint32_t i, uint32_t n)
{
    if (!t->strings.names[i][0])
        return 0;
    for (uint32_t j = i + 1; j < n; j++)
        if (!strncmp(t->strings.names[i], t->strings.names[j], ETH_GSTRING_LEN))
            return 0;
    return 1;
}

/* Features: the enabled names, sorted, as %v of a []string. */
static void features(const struct probe *p)
{
    const struct doctor_log *l = p->log;
    struct tables *t = p->t;
    char list[LOG_LINE_MAX];
    uint32_t n = 0;
    const char *error = names(p, ETH_SS_FEATURES, &n);
    if (error) {
        doctor_printf(l, "features: error: %s", error);
        return;
    }
    const char **on = t->enabled;
    unsigned count = 0;
    if (n) {
        t->features.cmd = ETHTOOL_GFEATURES;
        t->features.blocks = (n + 31) / 32;
        int e = ethtool(p, &t->features);
        if (e) {
            doctor_printf(l, "features: error: %s", go_errno_text(e));
            return;
        }
    }
    for (uint32_t i = 0; i < n; i++)
        if (last_feature(t, i, n) && (t->features.block[i / 32][2] >> (i % 32) & 1)) {
            unsigned k = count++;
            for (; k && strncmp(on[k - 1], t->strings.names[i], ETH_GSTRING_LEN) > 0; k--)
                on[k] = on[k - 1];
            on[k] = t->strings.names[i];
        }
    size_t used = 0;
    for (unsigned i = 0; i < count && used < sizeof list; i++)
        used +=
            fmt(list + used, sizeof list - used, "%s%.*s", i ? " " : "", ETH_GSTRING_LEN, on[i]);
    doctor_printf(l, "features: [%s]", count ? list : "");
}

/* Stats: printStats' warnings for the AWS ENA allowance counters. */
static void stats(const struct probe *p)
{
    const struct doctor_log *l = p->log;
    struct tables *t = p->t;
    struct ethtool_drvinfo drvinfo = {.cmd = ETHTOOL_GDRVINFO};
    int e = ethtool(p, &drvinfo);
    if (e) {
        doctor_printf(l, "stats: error: %s", go_errno_text(e));
        return;
    }
    uint32_t n = drvinfo.n_stats;
    const char *error = names(p, ETH_SS_STATS, &n);
    if (error) {
        doctor_printf(l, "stats: error: %s", error);
        return;
    }
    t->stats.cmd = ETHTOOL_GSTATS;
    t->stats.n = n;
    e = ethtool(p, &t->stats);
    if (e) {
        doctor_printf(l, "stats: error: %s", go_errno_text(e));
        return;
    }
    /* An "exceeded" counter warns once it counts; an "available" one when it runs out. */
    static const struct {
        const char *name;
        uint8_t warns_at_zero;
    } counters[] = {{"bw_in_allowance_exceeded", 0},     {"bw_out_allowance_exceeded", 0},
                    {"conntrack_allowance_exceeded", 0}, {"linklocal_allowance_exceeded", 0},
                    {"pps_allowance_exceeded", 0},       {"conntrack_allowance_available", 1}};
    enum {
        COUNTERS = sizeof counters / sizeof *counters
    };
    uint32_t last[COUNTERS] = {0};
    for (uint32_t i = 0; i < n; i++)
        for (unsigned k = 0; k < COUNTERS; k++)
            if (!strncmp(t->strings.names[i], counters[k].name, ETH_GSTRING_LEN))
                last[k] = i + 1;
    for (uint32_t i = 0; i < n; i++)
        for (unsigned k = 0; k < COUNTERS; k++) {
            unsigned long long v = (unsigned long long)t->stats.value[i];
            if (last[k] == i + 1 && counters[k].warns_at_zero == (v == 0))
                doctor_printf(l, "stats: warning: %s = %llu %s 0", counters[k].name, v,
                              v ? ">" : "==");
        }
}

static void check_interface(const struct doctor_log *l, const char *name, int fd)
{
    struct tables *t =
        mmap(NULL, sizeof *t, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (t != MAP_FAILED) {
        char prefix[IF_NAMESIZE + 16];
        fmt(prefix, sizeof prefix, "%s%s: ", l->prefix, name);
        const struct doctor_log each = {l->fn, l->ctx, prefix};
        char error[ERROR_MAX];
        const struct probe p = {&each, fd, name, t, &error};
        features(&p);
        stats(&p);
        munmap(t, sizeof *t);
    }
}

static void close_ethtool(struct doctor_interfaces *ifs)
{
    close(ifs->fd);
    ifs->fd = -1;
}

enum doctor_progress doctor_ethtool_step(struct doctor_interfaces *ifs, const struct doctor_log *l)
{
    if (ifs->fd < 0) {
        ifs->fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (ifs->fd < 0) {
            doctor_printf(l, "could not create ethtool: %s", go_errno_text(errno));
            return DOCTOR_DONE;
        }
        if (netlink_dump(RTM_GETLINK, sizeof(struct ifinfomsg), link_visit, ifs)) {
            close_ethtool(ifs);
            return DOCTOR_DONE;
        }
    }
    if (ifs->next < ifs->n)
        check_interface(l, ifs->name[ifs->next++], ifs->fd);
    if (ifs->next < ifs->n)
        return DOCTOR_MORE;
    close_ethtool(ifs);
    return DOCTOR_DONE;
}
