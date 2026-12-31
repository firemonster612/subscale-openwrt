/* Create the Linux TUN and exchange IP packets without allocation. MTU setup follows
 * Tailscale's wireguard-go/tun, BSD-3-Clause; the virtio-net header and offloads
 * follow its tun_linux.go (initFromFlags, Read, Write).
 * Copyright (c) Tailscale Inc & contributors. */
#define _GNU_SOURCE
#include "os/tun.h"
#include "base/go_errno.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/pages.h"
#include "metrics/metrics.h"
#include "os/tun_stats.h"
#include "proto/gro.h"
#include "proto/gso.h"
#include "proto/vnet.h"
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>

/* Linux UAPI, kept here because the musl sysroots contain libc headers only. */
// NOLINTNEXTLINE(misc-include-cleaner) -- musl defines _IOW for <sys/ioctl.h> in bits/ioctl.h
#define TUNSETIFF _IOW('T', 202, int)
#define TUNSETOFFLOAD _IOW('T', 208, unsigned int)
// NOLINTNEXTLINE(misc-include-cleaner) -- musl defines _IOR for <sys/ioctl.h> in bits/ioctl.h
#define TUNGETIFF _IOR('T', 210, int)
#define IFF_TUN 0x0001
#define IFF_NO_PI 0x1000
#define IFF_VNET_HDR 0x4000
#define TUN_F_CSUM 0x01
#define TUN_F_TSO4 0x02
#define TUN_F_TSO6 0x04
#define TUN_F_USO4 0x20
#define TUN_F_USO6 0x40
#define TCP_OFFLOADS (TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6)
#define UDP_OFFLOADS (TUN_F_USO4 | TUN_F_USO6)

/* The frame tun_read cuts packets from, or the packets tun_queue holds: tun_queue
 * writes while a frame is pending and tun_read flushes before it reads. One spare
 * byte past the largest frame flags a truncated read. Pages cost RSS only once
 * traffic reaches them. */
static _Alignas(PAGES_MIN_SIZE) uint8_t buf[VNET_HDR_LEN + 65535 + 1];
static struct gro gro;
static struct tun_state {
    uint8_t vnet;
    unsigned next; /* the frame's next packet */
    struct gso_frame frame;
    size_t queued;    /* bytes of buf that queued packets fill */
    unsigned packets; /* queued packets */
    int fd;
} tun = {.fd = -1};
static void flush_fire(struct loop_timer *t);
static struct loop_timer flush_timer = {.cb = flush_fire};

static int buf_busy(void)
{
    return tun.packets || tun_read_pending();
}
static struct pages_idle buf_idle = {.memory = buf, .len = sizeof buf, .busy = buf_busy};

/* SIOCSIFMTU on the interface req names. Returns 0, or -1 with errno. */
static int set_mtu(struct ifreq *req, unsigned mtu)
{
    int ctl = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (ctl < 0)
        return -1;
    req->ifr_mtu = (int)mtu;
    int result = ioctl(ctl, SIOCSIFMTU, req), err = errno;
    close(ctl);
    errno = err;
    return result;
}
/* initFromFlags: given the virtio-net header, TCP offload is required, and UDP's
 * (Linux 6.2) is optional; without it the kernel sends no UDP segments and we
 * coalesce none. Returns 0, or -1 with errno. */
static int offload(int fd, struct ifreq *req)
{
    tun = (struct tun_state){.fd = -1};
    gro = (struct gro){0};
    if (ioctl(fd, TUNGETIFF, req) < 0)
        return -1;
    if (!(req->ifr_flags & IFF_VNET_HDR))
        return 0;
    if (ioctl(fd, TUNSETOFFLOAD, (unsigned long)TCP_OFFLOADS) < 0)
        return -1;
    tun.vnet = 1;
    if (ioctl(fd, TUNSETOFFLOAD, (unsigned long)(TCP_OFFLOADS | UDP_OFFLOADS)) < 0)
        tun_gro_disable(GRO_UDP_OFF);
    return 0;
}

int tun_name_valid(const char *name)
{
    return *name && strlen(name) < IFNAMSIZ && !strchr(name, '/') && !strchr(name, '%');
}

int tun_open(const char *name)
{
    if (!name)
        name = TUN_DEFAULT_NAME;
    if (!tun_name_valid(name)) {
        errno = EINVAL;
        return -1;
    }
    int fd = open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        int err = errno;
        if (err == ENOENT)
            log_printf("CreateTUN(\"%s\") failed; /dev/net/tun does not exist", name);
        else
            log_printf("CreateTUN(%s) failed: %s", name, go_errno_text(err));
        errno = err;
        return -1;
    }
    struct ifreq req = {0};
    memcpy(req.ifr_name, name, strlen(name) + 1);
    req.ifr_flags = IFF_TUN | IFF_NO_PI | IFF_VNET_HDR;
    if (ioctl(fd, TUNSETIFF, &req) < 0 || offload(fd, &req)) {
        int err = errno;
        log_printf("CreateTUN(%s) failed: %s", name, go_errno_text(err));
        close(fd);
        errno = err;
        return -1;
    }
    if (set_mtu(&req, TUN_MTU)) {
        int err = errno;
        log_printf("failed to set MTU of TUN device \"%s\": %s", name, go_errno_text(err));
        close(fd);
        errno = err;
        return -1;
    }
    tun.fd = fd;
    tun_stats_start(name);
    return fd;
}

/* A device without the virtio-net header: one packet per read. */
static ssize_t read_plain(void *packet)
{
    /* One spare byte past the MTU detects packets the kernel would otherwise truncate. */
    unsigned char spare;
    // NOLINTNEXTLINE(misc-include-cleaner) -- musl defines iovec for <sys/uio.h> in bits/alltypes.h
    struct iovec iov[2] = {{packet, TUN_MTU}, {&spare, 1}};
    ssize_t n;
    do
        n = readv(tun.fd, iov, 2);
    while (n < 0 && errno == EINTR);
    if (n > (ssize_t)TUN_MTU) {
        errno = EMSGSIZE;
        return -1;
    }
    return n;
}
static void flush_counted(void)
{
    unsigned packets = tun.packets;
    if (packets && tun_flush())
        metrics_add(METRIC_DROP_IN_ERROR, packets);
}
ssize_t tun_read(void *packet, size_t capacity)
{
    if (capacity < TUN_MTU) {
        errno = EMSGSIZE;
        return -1;
    }
    if (!tun.vnet)
        return read_plain(packet);
    if (!tun_read_pending()) {
        flush_counted();
        ssize_t n;
        do
            n = read(tun.fd, buf, sizeof buf);
        while (n < 0 && errno == EINTR);
        if (n < 0)
            return -1;
        pages_idle_touch(&buf_idle);
        tun.next = 0;
        /* Drop what handleVirtioRead rejects, a truncated frame, and oversized packets. */
        if ((size_t)n == sizeof buf || gso_frame_init(&tun.frame, buf, (size_t)n) ||
            gso_frame_max(&tun.frame) > TUN_MTU) {
            tun.frame.segments = 0;
            return 0;
        }
    }
    return (ssize_t)gso_frame_segment(&tun.frame, tun.next++, packet);
}
int tun_read_pending(void)
{
    return tun.next < tun.frame.segments;
}

static ssize_t write_iov(const struct iovec *iov, unsigned n)
{
    ssize_t written;
    do
        written = writev(tun.fd, iov, (int)n);
    while (written < 0 && errno == EINTR);
    return written;
}
ssize_t tun_write(const void *packet, size_t size)
{
    static const uint8_t no_offload[VNET_HDR_LEN];
    if (!size || size > TUN_MTU) {
        errno = EMSGSIZE;
        return -1;
    }
    flush_counted();
    struct iovec iov[2] = {{(void *)no_offload, VNET_HDR_LEN}, {(void *)packet, size}};
    if (write_iov(iov + !tun.vnet, 1 + tun.vnet) < 0)
        return -1;
    return (ssize_t)size;
}

static void flush_fire(struct loop_timer *t)
{
    (void)t;
    flush_counted();
}
int tun_queue(const void *packet, size_t size)
{
    if (!tun.vnet || tun_read_pending())
        return tun_write(packet, size) < 0 ? -1 : 0;
    if (!size || size > TUN_MTU) {
        errno = EMSGSIZE;
        return -1;
    }
    if (tun.packets == GRO_MAX_PACKETS || tun.queued + size > sizeof buf)
        flush_counted();
    if (!tun.packets) {
        loop_timer_set(&flush_timer, 0);
        pages_idle_touch(&buf_idle);
    }
    gro_add(&gro, buf + tun.queued, packet, size);
    tun.queued += size;
    tun.packets++;
    return 0;
}
int tun_flush(void)
{
    int err = 0;
    uint64_t deadline = 0;
    for (unsigned i = 0; i < gro.n; i++) {
        uint8_t hdr[VNET_HDR_LEN];
        struct iovec iov[GRO_MAX_IOV];
        unsigned n = gro_write(&gro, i, hdr, iov);
        while (write_iov(iov, n) < 0) {
            int error = errno;
            if (error == EAGAIN && loop_wait_writable(tun.fd, &deadline))
                continue;
            err = error;
            break;
        }
    }
    gro_reset(&gro);
    tun.queued = 0;
    tun.packets = 0;
    loop_timer_stop(&flush_timer);
    errno = err;
    return err ? -1 : 0;
}

void tun_gro_disable(unsigned off)
{
    gro.off |= (uint8_t)off;
}
void tun_close(void)
{
    tun_stats_stop();
    loop_timer_stop(&flush_timer);
    if (tun.fd >= 0)
        close(tun.fd);
    tun = (struct tun_state){.fd = -1};
    gro = (struct gro){0};
    pages_idle_stop(&buf_idle);
}
