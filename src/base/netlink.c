/* The one rtnetlink client: a shared request/reply buffer, message builders, and request
 * exchanges that check sequence numbers, interrupted dumps and ACKs. */
#include "base/netlink.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h> // IWYU pragma: keep -- struct timeval; musl defines it in bits/alltypes.h.
#include <sys/types.h>
#include <sys/uio.h> // IWYU pragma: keep -- struct iovec; musl defines it in bits/alltypes.h.
#include <unistd.h>

enum {
    NETLINK_TIMEOUT_MS = 2000
};
/* The one request and reply buffer. A visit callback borrows the reply in it, so starting
 * another request then would overwrite what it reads: netlink_message aborts instead. An
 * attribute that does not fit marks the request overflowed, and sending it fails. */
static struct {
    union {
        max_align_t alignment;
        uint8_t data[NETLINK_DATAGRAM_MAX];
    } buffer;
    uint32_t sequence;
    uint8_t replying, overflowed;
} netlink;
static const struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};

int netlink_dump(unsigned type, size_t size, netlink_visit_fn *visit, void *ctx)
{
    int fd;
    int error = netlink_open(&fd);
    if (error)
        return error;
    netlink_message(type, NLM_F_DUMP, size);
    error = netlink_exchange(fd, visit, ctx);
    close(fd);
    return error;
}

int netlink_ifaddr(const struct nlmsghdr *h, struct netlink_address *out)
{
    const struct ifaddrmsg *a = NLMSG_DATA(h);
    if (h->nlmsg_type != RTM_NEWADDR || h->nlmsg_len < NLMSG_LENGTH(sizeof *a) ||
        (a->ifa_family != AF_INET && a->ifa_family != AF_INET6))
        return false;
    *out = (struct netlink_address){.prefix = {.family = a->ifa_family, .bits = a->ifa_prefixlen},
                                    .index = a->ifa_index};
    size_t n, size = netaddr_ip_len(a->ifa_family);
    unsigned got = 0; /* the attribute type copied */
    for (const struct rtattr *r = netlink_attrs(h, sizeof *a, &n); RTA_OK(r, n);
         r = RTA_NEXT(r, n)) {
        if (RTA_PAYLOAD(r) == size &&
            (r->rta_type == IFA_LOCAL || (r->rta_type == IFA_ADDRESS && !got))) {
            memcpy(out->prefix.ip, RTA_DATA(r), size);
            got = r->rta_type;
        }
    }
    return got && !n && out->prefix.bits <= size * 8;
}
int netlink_open(int *fd)
{
    return netlink_open_protocol(NETLINK_ROUTE, fd);
}

int netlink_open_protocol(int protocol, int *fd)
{
    *fd = -1;
    int s = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, protocol);
    if (s < 0)
        return errno;
    struct sockaddr_nl local = {.nl_family = AF_NETLINK};
    // NOLINTNEXTLINE(misc-include-cleaner) -- musl defines struct timeval in bits/alltypes.h.
    struct timeval timeout = {.tv_sec = NETLINK_TIMEOUT_MS / 1000};
    if (bind(s, (void *)&local, sizeof local) < 0 ||
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout) < 0) {
        int err = errno;
        close(s);
        return err;
    }
    *fd = s;
    return 0;
}

struct nlmsghdr *netlink_message(unsigned type, unsigned flags, size_t size)
{
    if (netlink.replying)
        abort(); /* a visit callback started a request: see netlink_visit_fn */
    if (NLMSG_SPACE(size) >= sizeof netlink.buffer.data)
        abort(); /* the caller writes size bytes after the header: there is no refusing it */
    netlink.overflowed = 0;
    memset(netlink.buffer.data, 0, NLMSG_SPACE(size));
    struct nlmsghdr *h = (void *)netlink.buffer.data;
    h->nlmsg_len = NLMSG_LENGTH(size);
    h->nlmsg_type = (uint16_t)type;
    h->nlmsg_flags = (uint16_t)(NLM_F_REQUEST | flags);
    h->nlmsg_seq = ++netlink.sequence;
    return h;
}

void netlink_attr(unsigned type, const void *value, size_t size)
{
    struct nlmsghdr *h = (void *)netlink.buffer.data;
    size_t offset = NLMSG_ALIGN(h->nlmsg_len), end = offset + RTA_ALIGN(RTA_LENGTH(size));
    /* The last word stays free, so a nest that does not fit still leaves netlink_end an
     * offset inside the buffer. */
    if (end >= sizeof netlink.buffer.data) {
        netlink.overflowed = 1;
        return;
    }
    struct rtattr *a = (void *)(netlink.buffer.data + offset);
    a->rta_type = (uint16_t)type;
    a->rta_len = (uint16_t)RTA_LENGTH(size);
    memcpy(RTA_DATA(a), value, size);
    memset((uint8_t *)a + a->rta_len, 0, end - offset - a->rta_len);
    h->nlmsg_len = (uint32_t)end;
}

size_t netlink_nest(unsigned type)
{
    struct nlmsghdr *h = (void *)netlink.buffer.data;
    size_t offset = NLMSG_ALIGN(h->nlmsg_len);
    netlink_attr(type | NLA_F_NESTED, "", 0);
    return offset;
}

void netlink_end(size_t offset)
{
    struct nlmsghdr *h = (void *)netlink.buffer.data;
    struct rtattr *a = (void *)(netlink.buffer.data + offset);
    a->rta_len = (uint16_t)(h->nlmsg_len - offset);
}

/* Sends one request to the kernel: 0 or errno. */
static int send_request(int fd, const struct nlmsghdr *request)
{
    ssize_t sent;
    do
        sent = sendto(fd, request, request->nlmsg_len, 0, (const void *)&kernel, sizeof kernel);
    while (sent < 0 && errno == EINTR);
    return sent < 0 ? errno : 0;
}

static int reply_error(const struct nlmsghdr *h)
{
    int err = 0;
    if (h->nlmsg_len >= NLMSG_LENGTH(sizeof err))
        memcpy(&err, NLMSG_DATA(h), sizeof err);
    else if (h->nlmsg_type == NLMSG_ERROR)
        return EPROTO;
    if (err < 0)
        return -err;
    return err ? EPROTO : 0;
}

/* The replies an exchange waits for: those to request seq, or to the count operations
 * numbered from seq in a transaction. */
struct replies {
    uint32_t seq;
    unsigned count, pending; /* a transaction's operations, and those not yet ACKed */
    bool dump;
    int result; /* the first error, or 0 */
    netlink_visit_fn *visit;
    void *ctx;
};
/* Ends the exchange with result. */
static bool finish(struct replies *r, int result)
{
    r->result = result;
    return true;
}
static bool visit_reply(struct replies *r, struct nlmsghdr *h)
{
    if (r->visit) {
        netlink.replying = 1;
        int err = r->visit(h, r->ctx);
        netlink.replying = 0;
        if (err && !r->result)
            r->result = err;
    }
    return !r->dump;
}
/* Takes one reply message: whether it ends the exchange, whose result is then r->result. */
static bool reply(struct replies *r, struct nlmsghdr *h)
{
    uint32_t index = h->nlmsg_seq - r->seq;
    if (r->count ? index >= r->count : index != 0)
        return false;
    if (h->nlmsg_type != NLMSG_ERROR && h->nlmsg_type != NLMSG_DONE)
        return visit_reply(r, h);
    if (h->nlmsg_type == NLMSG_ERROR && h->nlmsg_len < NLMSG_LENGTH(sizeof(int)))
        return finish(r, EPROTO);
    int err = reply_error(h);
    if (r->count) {
        r->pending--;
        if (err && !r->result)
            r->result = err;
        return false;
    }
    if (err)
        return finish(r, err);
    if (h->nlmsg_flags & NLM_F_DUMP_INTR)
        return finish(r, EINTR);
    return h->nlmsg_type == NLMSG_DONE || !r->dump;
}
static int receive_replies(int fd, struct replies *r)
{
    for (;;) {
        struct sockaddr_nl from = {0};
        socklen_t fromlen = sizeof from;
        ssize_t n;
        /* Aborted transactions may ACK only failing operations. sendmsg is
         * synchronous: after an error, drain queued ACKs without waiting. */
        do
            n = recvfrom(fd, netlink.buffer.data, sizeof netlink.buffer.data,
                         MSG_TRUNC | (r->result && r->count ? MSG_DONTWAIT : 0), (void *)&from,
                         &fromlen);
        while (n < 0 && errno == EINTR);
        if (n < 0)
            return r->result ? r->result : errno;
        if ((size_t)n > sizeof netlink.buffer.data)
            return EMSGSIZE;
        if (from.nl_pid)
            continue;
        size_t remaining = (size_t)n;
        for (struct nlmsghdr *h = (void *)netlink.buffer.data; NLMSG_OK(h, remaining);
             h = NLMSG_NEXT(h, remaining)) {
            if (reply(r, h))
                return r->result;
        }
        if (remaining)
            return EPROTO;
        if (r->count && !r->pending)
            return r->result;
    }
}
const struct nlmsghdr *netlink_request(void)
{
    return netlink.overflowed ? NULL : (const void *)netlink.buffer.data;
}

int netlink_exchange(int fd, netlink_visit_fn *visit, void *ctx)
{
    const struct nlmsghdr *request = netlink_request();
    if (!request)
        return EMSGSIZE;
    struct replies r = {.seq = request->nlmsg_seq,
                        .dump = (request->nlmsg_flags & NLM_F_DUMP) == NLM_F_DUMP,
                        .visit = visit,
                        .ctx = ctx};
    int error = send_request(fd, request);
    return error ? error : receive_replies(fd, &r);
}

// NOLINTNEXTLINE(misc-include-cleaner) -- musl defines struct iovec in bits/alltypes.h.
int netlink_exchange_acked(int fd, const struct iovec *parts, size_t n, uint32_t seq,
                           unsigned count)
{
    struct msghdr msg = {.msg_name = (void *)&kernel,
                         .msg_namelen = sizeof kernel,
                         .msg_iov = (struct iovec *)parts,
                         .msg_iovlen = n};
    ssize_t sent;
    do
        sent = sendmsg(fd, &msg, 0);
    while (sent < 0 && errno == EINTR);
    if (sent < 0)
        return errno;
    struct replies r = {.seq = seq, .count = count, .pending = count};
    return receive_replies(fd, &r);
}

int netlink_batch_add(struct netlink_batch *batch)
{
    const struct nlmsghdr *h = netlink_request();
    if (!h)
        return EMSGSIZE;
    size_t n = NLMSG_ALIGN(h->nlmsg_len);
    if (n > sizeof batch->data - batch->size)
        return EMSGSIZE;
    memcpy((uint8_t *)batch->data + batch->size, h, n);
    batch->size += n;
    return 0;
}

int netlink_cursor_open(struct netlink_cursor *c, unsigned type, size_t size)
{
    int error = netlink_open(&c->fd);
    if (error)
        return error;
    struct nlmsghdr *request = netlink_message(type, NLM_F_DUMP, size);
    c->seq = request->nlmsg_seq;
    error = send_request(c->fd, request);
    if (error) {
        netlink_cursor_close(c);
        return error;
    }
    c->offset = c->len = 0;
    c->deadline = loop_now() + NETLINK_TIMEOUT_MS;
    return 0;
}

static int cursor_read(struct netlink_cursor *c)
{
    struct sockaddr_nl from = {0};
    socklen_t fromlen = sizeof from;
    ssize_t n =
        recvfrom(c->fd, c->data, sizeof c->data, MSG_TRUNC | MSG_DONTWAIT, (void *)&from, &fromlen);
    if (n < 0)
        return errno == EINTR || (errno == EAGAIN && loop_now() < c->deadline) ? EINPROGRESS
                                                                               : errno;
    if ((size_t)n > sizeof c->data)
        return EMSGSIZE;
    if (from.nl_pid)
        return EINPROGRESS;
    c->offset = 0;
    c->len = (size_t)n;
    c->deadline = loop_now() + NETLINK_TIMEOUT_MS;
    return 0;
}

int netlink_cursor_step(struct netlink_cursor *c, unsigned max, netlink_visit_fn *visit, void *ctx)
{
    if (c->offset == c->len) {
        int error = cursor_read(c);
        if (error)
            return error;
    }
    while (c->offset < c->len && max--) {
        struct nlmsghdr *h = (void *)((uint8_t *)c->data + c->offset);
        if (!NLMSG_OK(h, c->len - c->offset))
            return EPROTO;
        c->offset += NLMSG_ALIGN(h->nlmsg_len);
        if (h->nlmsg_seq != c->seq)
            continue;
        if (h->nlmsg_flags & NLM_F_DUMP_INTR)
            return EINTR;
        if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR)
            return reply_error(h);
        int error = visit(h, ctx);
        if (error)
            return error;
    }
    return EINPROGRESS;
}

void netlink_cursor_close(struct netlink_cursor *c)
{
    close(c->fd);
    c->fd = -1;
}
