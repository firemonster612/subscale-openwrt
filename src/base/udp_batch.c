/* Batched UDP sends and receive-offload trains, after Tailscale
 * net/batching/conn_linux.go (coalesceMessages, writeBatch, tryEnableUDPOffload,
 * getGSOSizeFromControl).
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/udp_batch.h"
#include "base/feature.h"
#include "base/netaddr.h"
#include "base/sock.h"
#include <errno.h>
#include <netinet/in.h>
#include <netinet/udp.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#ifdef __GLIBC__
#include <asm-generic/socket.h>
#endif
#include <unistd.h>

/* musl's 64-bit sendmmsg loops over sendmsg, one system call per message, so the batch
 * calls the kernel itself. Its msghdr has no padding on 32-bit and matches the kernel
 * with zeroed padding on little-endian 64-bit. */
_Static_assert(sizeof(size_t) == 4 || __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__,
               "msghdr padding is the kernel's");
_Static_assert(sizeof(struct udp_mmsg) == sizeof(struct mmsghdr) &&
                   offsetof(struct udp_mmsg, msg_len) == offsetof(struct mmsghdr, msg_len),
               "udp_mmsg is struct mmsghdr");

/* Exceeding these is EMSGSIZE. */
enum {
    MAX_IPV4_PAYLOAD = 65535 - 20 - 8,
    MAX_IPV6_PAYLOAD = 65535 - 8
};
/* neverGSOEqualTailSentinelPayload: WireGuard drops it as shorter than any message. */
static const uint8_t sentinel[1] = {0x07};

static void push_iov(struct udp_batch *b, const void *p, size_t n)
{
    b->iov[b->niov].iov_base = (void *)p;
    b->iov[b->niov++].iov_len = n;
    b->msgs[b->n - 1].msg_hdr.msg_iovlen++;
}
/* Finish the open message: a sentinel tail under never-gso-equal-tail, then the segment size. */
static void close_open(struct udp_batch *b)
{
    unsigned segs = b->open_segs;
    b->open_segs = 0;
    if (segs < 2)
        return;
    struct udp_mmsg *m = b->msgs + b->n - 1;
    if (b->sentinel && !b->tail)
        push_iov(b, sentinel, sizeof sentinel);
    struct cmsghdr *c = &b->ctrl[b->n - 1].h;
    c->cmsg_level = SOL_UDP;
    c->cmsg_type = UDP_SEGMENT;
    c->cmsg_len = CMSG_LEN(sizeof(uint16_t));
    memcpy(CMSG_DATA(c), &b->gso_size[b->n - 1], sizeof(uint16_t));
    m->msg_hdr.msg_control = c;
    m->msg_hdr.msg_controllen = CMSG_SPACE(sizeof(uint16_t));
}
void udp_batch_reset(struct udp_batch *b)
{
    b->n = b->niov = 0;
    b->open_segs = 0;
}
void udp_batch_to(struct udp_batch *b, const struct netaddr *to, size_t count)
{
    close_open(b);
    b->tolen = netaddr_sockaddr(to, &b->to);
    b->group_gso = b->gso && (!b->sentinel || count >= UDP_BATCH_SENTINEL_MIN);
}
/* Whether a datagram of len bytes extends the open message as one more segment. */
static int coalesces(const struct udp_batch *b, size_t len)
{
    size_t max = b->to.sa.sa_family == AF_INET ? MAX_IPV4_PAYLOAD : MAX_IPV6_PAYLOAD;
    unsigned segs = UDP_BATCH_SEGMENTS;
    if (b->sentinel) {
        max -= sizeof sentinel;
        segs--;
    }
    return b->group_gso && b->open_segs && !b->tail && len <= b->gso_size[b->n - 1] &&
        b->open_bytes + len <= max && b->open_segs < segs && (!b->sentinel || len > 1);
}
unsigned udp_batch_add(struct udp_batch *b, const uint8_t *head, size_t nhead, const uint8_t *body,
                       size_t n)
{
    size_t len = nhead + n;
    if (coalesces(b, len)) {
        b->open_segs++;
        b->open_bytes += len;
        b->tail = len < b->gso_size[b->n - 1];
    } else {
        close_open(b);
        b->names[b->n] = b->to;
        b->gso_size[b->n] = (uint16_t)len;
        b->msgs[b->n].msg_hdr = (struct msghdr){
            .msg_name = &b->names[b->n], .msg_namelen = b->tolen, .msg_iov = b->iov + b->niov};
        b->n++;
        b->open_segs = 1;
        b->open_bytes = len;
        b->tail = 0;
    }
    if (nhead)
        push_iov(b, head, nhead);
    push_iov(b, body, n);
    return b->n - 1u;
}
void udp_batch_end(struct udp_batch *b)
{
    close_open(b);
    /* A message that stayed single carries no segment size. */
    for (unsigned i = 0; i < b->n; i++)
        if (!b->msgs[i].msg_hdr.msg_control)
            b->gso_size[i] = 0;
}
int udp_batch_send(int fd, struct udp_batch *b, unsigned start)
{
    for (;;) {
        int sent = (int)syscall(SYS_sendmmsg, fd, b->msgs + start, b->n - start, 0);
        if (sent > 0)
            return sent;
        if (!sent)
            errno = EAGAIN;
        if (errno != EINTR)
            return -1;
    }
}

int udp_batch_gso_supported(int fd)
{
    int size;
    socklen_t len = sizeof size;
    return !getsockopt(fd, SOL_UDP, UDP_SEGMENT, &size, &len);
}
int udp_batch_gro_enable(int fd, int on)
{
    return setsockopt(fd, SOL_UDP, UDP_GRO, &on, sizeof on);
}
/* Decode the UDP_GRO stride and the kernel's cumulative receive-drop count. */
static size_t receive_control(struct msghdr *m, size_t n, int64_t *drops)
{
    size_t stride = n;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(m); c; c = CMSG_NXTHDR(m, c)) {
        uint32_t value;
        if (c->cmsg_len < CMSG_LEN(sizeof value))
            continue;
        memcpy(&value, CMSG_DATA(c), sizeof value);
        if (c->cmsg_level == SOL_UDP && c->cmsg_type == UDP_GRO) {
            stride = value && value < n ? value : n;
            if (!drops)
                return stride;
        } else if (drops && c->cmsg_level == SOL_SOCKET && c->cmsg_type == SO_RXQ_OVFL)
            *drops = value;
    }
    return stride;
}
/* udp_batch_recv's message, address, scatter entry and control space. */
struct udp_batch_rx {
    struct msghdr msg;
    union sockaddr_inet from;
    struct iovec vec;
    union {
        struct cmsghdr h;
        char b[(1 + UTS_HAS_CLIENTMETRICS) * CMSG_SPACE(sizeof(uint32_t))];
    } ctrl;
};
ssize_t udp_batch_recv(int fd, uint8_t *buf, size_t cap, struct netaddr *from, size_t *size,
                       int64_t *drops)
{
    struct udp_batch_rx rx;
    rx.vec.iov_base = buf;
    rx.vec.iov_len = cap;
    rx.msg = (struct msghdr){.msg_name = &rx.from,
                             .msg_namelen = sizeof rx.from,
                             .msg_iov = &rx.vec,
                             .msg_iovlen = 1,
                             .msg_control = &rx.ctrl,
                             .msg_controllen = sizeof rx.ctrl};
    ssize_t n;
    do
        n = recvmsg(fd, &rx.msg, 0);
    while (n < 0 && errno == EINTR);
    if (n < 0)
        return -1;
    *from = netaddr_from_sockaddr(&rx.from);
    *size = receive_control(&rx.msg, (size_t)n, drops);
    return n;
}
