/* A datagram socket in place of /dev/net/tun. */
#ifndef SUBSCALE_TEST_TUN_FIXTURE_H
#define SUBSCALE_TEST_TUN_FIXTURE_H
#include "../support/check.h"
#include "../support/wrap.h"
#include "os/tun.h"
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <stdarg.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>

static int tun_fixture_device_fd = -1, tun_fixture_device_flags;

int open(const char *path, int flags, ...)
{
    CHECK_STR(path, "/dev/net/tun");
    CHECK(flags == (O_RDWR | O_NONBLOCK | O_CLOEXEC));
    if (tun_fixture_device_fd >= 0)
        return tun_fixture_device_fd;
    errno = ENOENT;
    return -1;
}

/* ioctl's request is an int in musl and an unsigned long in glibc. */
#ifdef __GLIBC__
typedef unsigned long tun_fixture_ioctl_request;
#else
typedef int tun_fixture_ioctl_request;
#endif
int __wrap_ioctl(int fd, tun_fixture_ioctl_request request, ...)
{
    if ((unsigned)request == _IOR('T', 210, int)) { /* TUNGETIFF */
        CHECK(fd == tun_fixture_device_fd);
        va_list ap;
        va_start(ap, request);
        struct ifreq *req = va_arg(ap, struct ifreq *);
        va_end(ap);
        req->ifr_flags = (short)tun_fixture_device_flags;
    }
    return 0;
}
WRAP_STUB(ioctl);

static void tun_fixture_open_tun(int packets[2], int flags)
{
    CHECK(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, packets) == 0);
    tun_fixture_device_fd = packets[1];
    tun_fixture_device_flags = flags;
    CHECK(tun_open(NULL) == tun_fixture_device_fd);
    tun_fixture_device_fd = -1;
}
static void tun_fixture_open_vnet_tun(int packets[2])
{
    tun_fixture_open_tun(packets, 0x4000); /* IFF_VNET_HDR */
}

#endif
