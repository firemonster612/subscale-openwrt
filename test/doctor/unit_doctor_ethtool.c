/* The ethtool check's report for interfaces whose SIOCETHTOOL answers the test makes: one
 * with features and the ENA allowance stats, one without ethtool, and one with more
 * features than the check takes. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/wrap.h"
#include "base/log.h"
#include "doctor/doctor_internal.h"
#include <errno.h>
#include <linux/ethtool.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <stdarg.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>

static const char *const feature_names[] = {"rx-gro", "tx-checksumming", "rx-lro"};
static const char *const stat_names[] = {"rx_packets", "bw_in_allowance_exceeded",
                                         "conntrack_allowance_available"};
static const uint64_t stat_values[] = {100, 7, 0};

static void copy_names(struct ethtool_gstrings *g, const char *const *names, unsigned n)
{
    CHECK(g->len == n);
    for (unsigned i = 0; i < n; i++)
        strncpy((char *)g->data + i * ETH_GSTRING_LEN, names[i], ETH_GSTRING_LEN);
}
/* "nic0" answers every call, "huge0" claims 1025 features, and the rest support none. */
static int answer(const char *name, void *data)
{
    uint32_t cmd = *(const uint32_t *)data;
    int nic = !strcmp(name, "nic0"), huge = !strcmp(name, "huge0");
    if (cmd == ETHTOOL_GSSET_INFO && (nic || huge)) {
        struct ethtool_sset_info *info = data;
        CHECK(info->sset_mask == 1u << ETH_SS_FEATURES);
        info->data[0] = nic ? 3 : DOCTOR_ETHTOOL_STRINGS_MAX + 1;
        return 0;
    }
    if (!nic)
        return EOPNOTSUPP;
    struct ethtool_gstrings *g = data;
    struct ethtool_gfeatures *f = data;
    struct ethtool_stats *s = data;
    switch (cmd) {
    case ETHTOOL_GSTRINGS:
        copy_names(g, g->string_set == ETH_SS_FEATURES ? feature_names : stat_names, 3);
        return 0;
    case ETHTOOL_GFEATURES:
        CHECK(f->size == 1);
        f->features[0].active = 3; /* rx-gro and tx-checksumming */
        return 0;
    case ETHTOOL_GDRVINFO:
        ((struct ethtool_drvinfo *)data)->n_stats = 3;
        return 0;
    case ETHTOOL_GSTATS:
        CHECK(s->n_stats == 3);
        memcpy(s->data, stat_values, sizeof stat_values);
        return 0;
    default:
        return EOPNOTSUPP;
    }
}

/* ioctl's request is an int in musl and an unsigned long in glibc. */
#ifdef __GLIBC__
typedef unsigned long ioctl_request;
#else
typedef int ioctl_request;
#endif
int __wrap_ioctl(int fd, ioctl_request request, ...)
{
    (void)fd;
    CHECK((unsigned)request == SIOCETHTOOL);
    va_list ap;
    va_start(ap, request);
    struct ifreq *ifr = va_arg(ap, struct ifreq *);
    va_end(ap);
    errno = answer(ifr->ifr_name, ifr->ifr_data);
    return errno ? -1 : 0;
}
WRAP_STUB(ioctl);

static char lines[16][LOG_LINE_MAX];
static unsigned count;
static void line(void *ctx, const char *text)
{
    (void)ctx;
    CHECK(count < sizeof lines / sizeof *lines);
    strcpy(lines[count++], text);
}

int main(void)
{
    struct doctor_interfaces ifs = {.n = 3, .name = {"nic0", "bare0", "huge0"}};
    ifs.fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    CHECK(ifs.fd >= 0);
    const struct doctor_log log = {line, NULL, "ethtool: "};
    unsigned steps = 1;
    while (doctor_ethtool_step(&ifs, &log))
        steps++;
    CHECK(steps == 3 && ifs.fd == -1);
    static const char *const want[] = {
        "ethtool: nic0: features: [rx-gro tx-checksumming]",
        "ethtool: nic0: stats: warning: bw_in_allowance_exceeded = 7 > 0",
        "ethtool: nic0: stats: warning: conntrack_allowance_available = 0 == 0",
        "ethtool: bare0: features: error: operation not supported",
        "ethtool: bare0: stats: error: operation not supported",
        ("ethtool: huge0: features: error: ethtool currently doesn't support more than 1024 "
         "entries, received 1025"),
        "ethtool: huge0: stats: error: operation not supported",
    };
    CHECK(count == sizeof want / sizeof *want);
    for (unsigned i = 0; i < count; i++)
        CHECK_STR(lines[i], want[i]);
    return 0;
}
