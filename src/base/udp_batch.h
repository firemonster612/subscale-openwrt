/* Batched UDP on Linux, after Tailscale net/batching/conn_linux.go: one sendmmsg carries
 * many datagrams, runs to one address share a message through UDP segmentation offload
 * (UDP_SEGMENT, Linux 4.18), and receive offload (UDP_GRO, Linux 5.0) hands over a train
 * of datagrams that the caller splits at the segment size. */
#ifndef SUBSCALE_UDP_BATCH_H
#define SUBSCALE_UDP_BATCH_H
#include "base/netaddr.h"
#include "base/sock.h"
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/uio.h>

enum {
    /* Datagrams one batch carries; the reference reads and writes 128. */
    UDP_BATCH_DGRAMS = 48,
    /* udpSegmentMaxDatagrams, the kernel's UDP_MAX_SEGMENTS. */
    UDP_BATCH_SEGMENTS = 64,
    /* The largest UDP payload, so the size of a GRO train or a GSO message. */
    UDP_BATCH_TRAIN = 65535,
    /* appendSentinelTailBatchSizeThreshold: under never-gso-equal-tail, an address
     * with fewer datagrams than this in the batch gets no segmentation. */
    UDP_BATCH_SENTINEL_MIN = 8
};

/* struct mmsghdr's layout, which libc declares only under _GNU_SOURCE. */
struct udp_mmsg {
    struct msghdr msg_hdr;
    unsigned msg_len;
};
/* Messages for one sendmmsg. Fill with udp_batch_to and udp_batch_add, then
 * udp_batch_end; msgs[0, n) are ready. */
struct udp_batch {
    uint8_t gso;      /* coalesce runs with UDP_SEGMENT */
    uint8_t sentinel; /* never-gso-equal-tail: end equal runs with a 1-byte datagram */
    uint8_t group_gso, tail;
    uint16_t n, niov;
    size_t open_bytes; /* payload in msgs[n - 1] */
    unsigned open_segs;
    union sockaddr_inet to;
    socklen_t tolen;
    struct udp_mmsg msgs[UDP_BATCH_DGRAMS];
    uint16_t gso_size[UDP_BATCH_DGRAMS]; /* zero: one datagram */
    union {
        struct cmsghdr h;
        char b[CMSG_SPACE(sizeof(uint16_t))];
    } ctrl[UDP_BATCH_DGRAMS];
    union sockaddr_inet names[UDP_BATCH_DGRAMS];
    /* Header and body per datagram, plus a sentinel per message. */
    struct iovec iov[3 * UDP_BATCH_DGRAMS];
};
/* Empty the batch, keeping gso and sentinel. */
void udp_batch_reset(struct udp_batch *b);
/* The following count datagrams go to `to`. */
void udp_batch_to(struct udp_batch *b, const struct netaddr *to, size_t count);
/* Append head (nhead may be 0) and body as one datagram: a segment of the open
 * message where the coalescing rules allow, else a new message. Returns the message
 * index. The caller adds at most UDP_BATCH_DGRAMS datagrams between resets. */
unsigned udp_batch_add(struct udp_batch *b, const uint8_t *head, size_t nhead, const uint8_t *body,
                       size_t n);
void udp_batch_end(struct udp_batch *b);
/* sendmmsg of msgs[start, n): the number sent, or -1 with errno for msgs[start]. */
int udp_batch_send(int fd, struct udp_batch *b, unsigned start);

/* Whether the kernel segments sends on fd (UDP_SEGMENT). */
int udp_batch_gso_supported(int fd);
/* Turn receive offload on or off; returns 0 or -1 with errno. */
int udp_batch_gro_enable(int fd, int on);
/* Receive one datagram, or a GRO train of them, into buf (UDP_BATCH_TRAIN bytes hold
 * any). Returns its length, or -1 with errno; *from is the sender and *size the length
 * of each datagram in the train, all but the last of which are exactly *size; *size
 * is never 0 for a nonempty receive. If drops is supplied, the control message's cumulative
 * drop count updates *drops. A receive with no such message leaves it alone. */
ssize_t udp_batch_recv(int fd, uint8_t *buf, size_t cap, struct netaddr *from, size_t *size,
                       int64_t *drops);
#endif
