/* Configure Linux UDP forwarding features through bounded ethtool ioctls. */
#define _GNU_SOURCE
#include "os/udp_gro.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "os/netmon.h"
#include <errno.h>
#include <net/if.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

/* Linux UAPI, absent from the libc-only musl sysroot. */
enum {
    GRO_FEATURES = 256,
    SIOC_ETHTOOL = 0x8946,
    ETH_GSSET_INFO = 0x37,
    ETH_GSTRINGS = 0x1b,
    ETH_SFEATURES = 0x3b,
    ETH_SS_FEATURES = 4
};
struct gro_strings {
    uint32_t cmd, set, len;
    char names[GRO_FEATURES][32];
};
static struct gro_strings udp_gro_strings;

static int set_features(int fd, struct ifreq *req)
{
    struct {
        uint32_t cmd, reserved;
        uint64_t mask;
        uint32_t count;
    } info = {ETH_GSSET_INFO, 0, UINT64_C(1) << ETH_SS_FEATURES, 0};
    req->ifr_data = (void *)&info;
    if (ioctl(fd, SIOC_ETHTOOL, req) < 0)
        return -1;
    if (!info.count || info.count > GRO_FEATURES) {
        errno = EOVERFLOW;
        return -1;
    }
    udp_gro_strings.cmd = ETH_GSTRINGS;
    udp_gro_strings.set = ETH_SS_FEATURES;
    udp_gro_strings.len = info.count;
    req->ifr_data = (void *)&udp_gro_strings;
    if (ioctl(fd, SIOC_ETHTOOL, req) < 0)
        return -1;
    struct {
        uint32_t cmd, size;
        struct {
            uint32_t valid, requested;
        } block[GRO_FEATURES / 32];
    } features = {.cmd = ETH_SFEATURES, .size = (info.count + 31) / 32};
    for (unsigned i = 0; i < info.count; i++) {
        int enable = !memcmp(udp_gro_strings.names[i], "rx-udp-gro-forwarding",
                             sizeof "rx-udp-gro-forwarding");
        int disable = !memcmp(udp_gro_strings.names[i], "rx-gro-list", sizeof "rx-gro-list");
        if (enable || disable) {
            features.block[i / 32].valid |= UINT32_C(1) << (i % 32);
            if (enable)
                features.block[i / 32].requested |= UINT32_C(1) << (i % 32);
        }
    }
    req->ifr_data = (void *)&features;
    return ioctl(fd, SIOC_ETHTOOL, req);
}

void udp_gro_set(char *warning, size_t cap)
{
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    int err = fd < 0 ? errno : 0;
    if (fd >= 0) {
        struct ifreq req = {0};
        fmt_copy(req.ifr_name, sizeof req.ifr_name, netmon_default_interface());
        if (set_features(fd, &req))
            err = errno;
        close(fd);
    }
    if (err)
        fmt(warning, cap,
            "error enabling UDP GRO forwarding: error enabling UDP GRO forwarding: %s",
            go_errno_text(err));
    else if (cap)
        warning[0] = 0;
}
