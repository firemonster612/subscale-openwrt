/* A fake nf_tables kernel behind the netfilter netlink socket: tables, chains and rules,
 * enough for linuxfw's requests. Each request goes to the transcript a test hashes. */
#ifndef SUBSCALE_TEST_NFT_FIXTURE_H
#define SUBSCALE_TEST_NFT_FIXTURE_H
#include "../support/check.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/netlink.h"
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

/* The transcript: each request and command in order, then hashed. */
static int nft_fixture_transcript = -1;
static void nft_fixture_record(const void *data, size_t n)
{
    CHECK(write(nft_fixture_transcript, data, n) == (ssize_t)n);
}

enum {
    NFT_FIXTURE_FD = 901,
    NFT_FIXTURE_NFT_SUBSYS = 10,
    NFT_FIXTURE_BATCH_BEGIN = 16,
    NFT_FIXTURE_BATCH_END = 17,
    NFT_FIXTURE_NAME_MAX = 32,
    NFT_FIXTURE_RULES = 64,
    NFT_FIXTURE_RULE_ATTRS = 768,
    NFT_FIXTURE_MSG_NEWTABLE = 0,
    NFT_FIXTURE_MSG_GETTABLE,
    NFT_FIXTURE_MSG_DELTABLE,
    NFT_FIXTURE_MSG_NEWCHAIN,
    NFT_FIXTURE_MSG_GETCHAIN,
    NFT_FIXTURE_MSG_DELCHAIN,
    NFT_FIXTURE_MSG_NEWRULE,
    NFT_FIXTURE_MSG_GETRULE,
    NFT_FIXTURE_MSG_DELRULE,
    NFT_FIXTURE_TYPE_MASK = 0x3fff, /* NLA_TYPE_MASK */
    NFT_FIXTURE_MULTI = 2           /* NLM_F_MULTI */
};
struct nft_fixture_object {
    uint8_t family;
    char table[NFT_FIXTURE_NAME_MAX], chain[NFT_FIXTURE_NAME_MAX];
};
struct nft_fixture_rule {
    struct nft_fixture_object at;
    uint8_t handle[8];
    size_t size;
    uint8_t
        attrs[NFT_FIXTURE_RULE_ATTRS]; /* NFTA_RULE_EXPRESSIONS and NFTA_RULE_USERDATA as sent */
};
static struct {
    struct nft_fixture_object tables[16], chains[32];
    size_t ntables, nchains, nrules;
    uint64_t handles;
    struct nft_fixture_rule rules[NFT_FIXTURE_RULES];
} nft_fixture_kernel, nft_fixture_saved;
static uint8_t nft_fixture_replies[64 * 1024];
static size_t nft_fixture_replies_len, nft_fixture_replies_read;

static const struct rtattr *nft_fixture_attr(const struct nlmsghdr *h, unsigned type)
{
    size_t left = h->nlmsg_len - NLMSG_LENGTH(4);
    for (const struct rtattr *a = (const void *)((const uint8_t *)NLMSG_DATA(h) + 4);
         RTA_OK(a, left); a = RTA_NEXT(a, left))
        if ((a->rta_type & NFT_FIXTURE_TYPE_MASK) == type)
            return a;
    return NULL;
}
static void nft_fixture_name(const struct nlmsghdr *h, unsigned type,
                             char out[NFT_FIXTURE_NAME_MAX])
{
    const struct rtattr *a = nft_fixture_attr(h, type);
    out[0] = 0;
    if (a)
        fmt_copy(out, NFT_FIXTURE_NAME_MAX, RTA_DATA(a));
}
/* The family, table and the chain named by attribute chain_attr (0 for none) of h. */
static struct nft_fixture_object nft_fixture_object(const struct nlmsghdr *h, unsigned chain_attr)
{
    struct nft_fixture_object o = {.family = *(const uint8_t *)NLMSG_DATA(h)};
    nft_fixture_name(h, 1, o.table);
    if (chain_attr)
        nft_fixture_name(h, chain_attr, o.chain);
    return o;
}
/* Whether b is what a names; a's empty fields match anything. */
static bool nft_fixture_same(const struct nft_fixture_object *a, const struct nft_fixture_object *b)
{
    return (!a->family || a->family == b->family) &&
        (!a->table[0] || !strcmp(a->table, b->table)) &&
        (!a->chain[0] || !strcmp(a->chain, b->chain));
}
static long nft_fixture_find_object(const struct nft_fixture_object *list, size_t n,
                                    const struct nft_fixture_object *o)
{
    for (size_t i = 0; i < n; i++)
        if (nft_fixture_same(o, list + i))
            return (long)i;
    return -1;
}
/* The index of the table that holds o, whatever chain o names; -1 for none. */
static long nft_fixture_find_table(const struct nft_fixture_object *o)
{
    struct nft_fixture_object table = {.family = o->family};
    memcpy(table.table, o->table, sizeof table.table);
    return nft_fixture_find_object(nft_fixture_kernel.tables, nft_fixture_kernel.ntables, &table);
}

static struct nlmsghdr *nft_fixture_reply(uint16_t type, uint16_t flags, uint32_t seq, size_t size)
{
    CHECK(nft_fixture_replies_len + NLMSG_SPACE(size) <= sizeof nft_fixture_replies);
    struct nlmsghdr *h = (void *)(nft_fixture_replies + nft_fixture_replies_len);
    memset(h, 0, NLMSG_SPACE(size));
    *h = (struct nlmsghdr){(uint32_t)NLMSG_LENGTH(size), type, flags, seq, 0};
    nft_fixture_replies_len += NLMSG_SPACE(size);
    return h;
}
static void nft_fixture_reply_error(const struct nlmsghdr *request, int error)
{
    struct nlmsghdr *h = nft_fixture_reply(NLMSG_ERROR, 0, request->nlmsg_seq, 4 + sizeof *request);
    int code = -error;
    memcpy(NLMSG_DATA(h), &code, sizeof code);
    memcpy((uint8_t *)NLMSG_DATA(h) + 4, request, sizeof *request);
}
static void nft_fixture_reply_object(const struct nlmsghdr *request, unsigned msg, uint8_t family,
                                     const void *attrs, size_t size)
{
    struct nlmsghdr *h = nft_fixture_reply((uint16_t)(NFT_FIXTURE_NFT_SUBSYS << 8 | msg),
                                           NFT_FIXTURE_MULTI, request->nlmsg_seq, 4 + size);
    *(uint8_t *)NLMSG_DATA(h) = family;
    memcpy((uint8_t *)NLMSG_DATA(h) + 4, attrs, size);
}
static size_t nft_fixture_put_attr(uint8_t *out, unsigned type, const void *value, size_t size)
{
    struct rtattr a = {(uint16_t)RTA_LENGTH(size), (uint16_t)type};
    memcpy(out, &a, sizeof a);
    memcpy(out + sizeof a, value, size);
    return RTA_ALIGN(a.rta_len);
}
static size_t nft_fixture_copy_attr(uint8_t *out, const struct rtattr *a)
{
    if (!a)
        return 0;
    memcpy(out, a, a->rta_len);
    return RTA_ALIGN(a->rta_len);
}

static void nft_fixture_dump_tables(const struct nlmsghdr *h)
{
    for (size_t i = 0; i < nft_fixture_kernel.ntables; i++) {
        uint8_t out[64];
        const char *t = nft_fixture_kernel.tables[i].table;
        nft_fixture_reply_object(h, NFT_FIXTURE_MSG_NEWTABLE, nft_fixture_kernel.tables[i].family,
                                 out, nft_fixture_put_attr(out, 1, t, strlen(t) + 1));
    }
    nft_fixture_reply(NLMSG_DONE, NFT_FIXTURE_MULTI, h->nlmsg_seq, 4);
}
static int nft_fixture_dump_rules(const struct nlmsghdr *h)
{
    struct nft_fixture_object o = nft_fixture_object(h, 2);
    if (o.chain[0] &&
        nft_fixture_find_object(nft_fixture_kernel.chains, nft_fixture_kernel.nchains, &o) < 0)
        return ENOENT;
    for (size_t i = 0; i < nft_fixture_kernel.nrules; i++) {
        const struct nft_fixture_rule *r = nft_fixture_kernel.rules + i;
        if (!nft_fixture_same(&o, &r->at))
            continue;
        uint8_t out[NFT_FIXTURE_RULE_ATTRS + 128];
        size_t n = nft_fixture_put_attr(out, 1, r->at.table, strlen(r->at.table) + 1);
        n += nft_fixture_put_attr(out + n, 2, r->at.chain, strlen(r->at.chain) + 1);
        n += nft_fixture_put_attr(out + n, 3, r->handle, sizeof r->handle);
        memcpy(out + n, r->attrs, r->size);
        nft_fixture_reply_object(h, NFT_FIXTURE_MSG_NEWRULE, r->at.family, out, n + r->size);
    }
    nft_fixture_reply(NLMSG_DONE, NFT_FIXTURE_MULTI, h->nlmsg_seq, 4);
    return 0;
}
static long nft_fixture_rule_at(const struct nlmsghdr *h, unsigned handle_attr)
{
    const struct rtattr *a = nft_fixture_attr(h, handle_attr);
    for (size_t i = 0; a && i < nft_fixture_kernel.nrules; i++)
        if (!memcmp(nft_fixture_kernel.rules[i].handle, RTA_DATA(a), 8))
            return (long)i;
    return -1;
}
/* A table whose new rules the fake kernel refuses, as a kernel without its module would. */
static const char *nft_fixture_refuse_table;
static int nft_fixture_new_rule(const struct nlmsghdr *h)
{
    struct nft_fixture_object o = nft_fixture_object(h, 2);
    if (nft_fixture_refuse_table && !strcmp(o.table, nft_fixture_refuse_table))
        return EOPNOTSUPP;
    if (nft_fixture_find_object(nft_fixture_kernel.chains, nft_fixture_kernel.nchains, &o) < 0)
        return ENOENT;
    CHECK(nft_fixture_kernel.nrules < NFT_FIXTURE_RULES);
    long at = nft_fixture_rule_at(h, 6);
    bool append = h->nlmsg_flags & NLM_F_APPEND;
    size_t i = at < 0 ? (append ? nft_fixture_kernel.nrules : 0) : (size_t)at + append;
    memmove(nft_fixture_kernel.rules + i + 1, nft_fixture_kernel.rules + i,
            (nft_fixture_kernel.nrules++ - i) * sizeof *nft_fixture_kernel.rules);
    struct nft_fixture_rule *r = nft_fixture_kernel.rules + i;
    r->at = o;
    uint64_t handle = ++nft_fixture_kernel.handles;
    for (unsigned b = 0; b < 8; b++)
        r->handle[b] = (uint8_t)(handle >> (56 - 8 * b));
    const struct rtattr *expr = nft_fixture_attr(h, 4), *user = nft_fixture_attr(h, 7);
    CHECK((expr ? expr->rta_len : 0) + (user ? user->rta_len : 0) + 8 <= NFT_FIXTURE_RULE_ATTRS);
    r->size = nft_fixture_copy_attr(r->attrs, expr);
    r->size += nft_fixture_copy_attr(r->attrs + r->size, user);
    return 0;
}
static void nft_fixture_remove_rule(size_t i)
{
    memmove(nft_fixture_kernel.rules + i, nft_fixture_kernel.rules + i + 1,
            (--nft_fixture_kernel.nrules - i) * sizeof *nft_fixture_kernel.rules);
}
static int nft_fixture_delete_rules(const struct nlmsghdr *h)
{
    struct nft_fixture_object o = nft_fixture_object(h, 2);
    if (nft_fixture_attr(h, 3)) {
        long i = nft_fixture_rule_at(h, 3);
        if (i < 0)
            return ENOENT;
        nft_fixture_remove_rule((size_t)i);
        return 0;
    }
    if (nft_fixture_find_object(nft_fixture_kernel.chains, nft_fixture_kernel.nchains, &o) < 0)
        return ENOENT;
    for (size_t i = nft_fixture_kernel.nrules; i-- > 0;)
        if (nft_fixture_same(&o, &nft_fixture_kernel.rules[i].at))
            nft_fixture_remove_rule(i);
    return 0;
}
static int nft_fixture_new_table(const struct nlmsghdr *h)
{
    struct nft_fixture_object o = nft_fixture_object(h, 0);
    if (nft_fixture_find_table(&o) < 0) {
        CHECK(nft_fixture_kernel.ntables <
              sizeof nft_fixture_kernel.tables / sizeof *nft_fixture_kernel.tables);
        nft_fixture_kernel.tables[nft_fixture_kernel.ntables++] = o;
    }
    return 0;
}
static int nft_fixture_delete_table(const struct nlmsghdr *h)
{
    struct nft_fixture_object o = nft_fixture_object(h, 0);
    long t = nft_fixture_find_table(&o);
    if (t < 0)
        return ENOENT;
    for (size_t i = nft_fixture_kernel.nrules; i-- > 0;)
        if (nft_fixture_same(&o, &nft_fixture_kernel.rules[i].at))
            nft_fixture_remove_rule(i);
    for (size_t i = nft_fixture_kernel.nchains; i-- > 0;)
        if (nft_fixture_same(&o, &nft_fixture_kernel.chains[i]))
            memmove(nft_fixture_kernel.chains + i, nft_fixture_kernel.chains + i + 1,
                    (--nft_fixture_kernel.nchains - i) * sizeof *nft_fixture_kernel.chains);
    memmove(nft_fixture_kernel.tables + t, nft_fixture_kernel.tables + t + 1,
            (--nft_fixture_kernel.ntables - (size_t)t) * sizeof *nft_fixture_kernel.tables);
    return 0;
}
static int nft_fixture_new_chain(const struct nlmsghdr *h)
{
    struct nft_fixture_object o = nft_fixture_object(h, 3);
    if (nft_fixture_find_table(&o) < 0)
        return ENOENT;
    if (nft_fixture_find_object(nft_fixture_kernel.chains, nft_fixture_kernel.nchains, &o) >= 0)
        return h->nlmsg_flags & NLM_F_EXCL ? EEXIST : 0;
    CHECK(nft_fixture_kernel.nchains <
          sizeof nft_fixture_kernel.chains / sizeof *nft_fixture_kernel.chains);
    nft_fixture_kernel.chains[nft_fixture_kernel.nchains++] = o;
    return 0;
}
static int nft_fixture_delete_chain(const struct nlmsghdr *h)
{
    struct nft_fixture_object o = nft_fixture_object(h, 3);
    long c = nft_fixture_find_object(nft_fixture_kernel.chains, nft_fixture_kernel.nchains, &o);
    if (c < 0)
        return ENOENT;
    for (size_t i = 0; i < nft_fixture_kernel.nrules; i++)
        if (nft_fixture_same(&o, &nft_fixture_kernel.rules[i].at))
            return EBUSY;
    memmove(nft_fixture_kernel.chains + c, nft_fixture_kernel.chains + c + 1,
            (--nft_fixture_kernel.nchains - (size_t)c) * sizeof *nft_fixture_kernel.chains);
    return 0;
}
/* Apply one nf_tables message; a GET queues its own replies. Returns 0 or errno. */
static int nft_fixture_apply(const struct nlmsghdr *h)
{
    CHECK(h->nlmsg_type >> 8 == NFT_FIXTURE_NFT_SUBSYS);
    switch (h->nlmsg_type & 0xff) {
    case NFT_FIXTURE_MSG_NEWTABLE:
        return nft_fixture_new_table(h);
    case NFT_FIXTURE_MSG_GETTABLE:
        nft_fixture_dump_tables(h);
        return 0;
    case NFT_FIXTURE_MSG_DELTABLE:
        return nft_fixture_delete_table(h);
    case NFT_FIXTURE_MSG_NEWCHAIN:
        return nft_fixture_new_chain(h);
    case NFT_FIXTURE_MSG_GETCHAIN: {
        struct nft_fixture_object o = nft_fixture_object(h, 3);
        return nft_fixture_find_object(nft_fixture_kernel.chains, nft_fixture_kernel.nchains, &o) <
                0
            ? ENOENT
            : 0;
    }
    case NFT_FIXTURE_MSG_DELCHAIN:
        return nft_fixture_delete_chain(h);
    case NFT_FIXTURE_MSG_NEWRULE:
        return nft_fixture_new_rule(h);
    case NFT_FIXTURE_MSG_GETRULE:
        return nft_fixture_dump_rules(h);
    case NFT_FIXTURE_MSG_DELRULE:
        return nft_fixture_delete_rules(h);
    default:
        CHECK(!"an nf_tables message the fake kernel does not know");
        return EINVAL;
    }
}
/* Record each message without its sequence number and port id, as the router pin does. */
static void nft_fixture_record_messages(const uint8_t *data, size_t size)
{
    for (const struct nlmsghdr *h = (const void *)data; NLMSG_OK(h, size);
         h = NLMSG_NEXT(h, size)) {
        char text[2 * NETLINK_DATAGRAM_MAX + 8] = "nft ";
        hex_encode(text + 4, (const void *)h, 8);
        hex_encode(text + 20, (const uint8_t *)h + 16, h->nlmsg_len - 16);
        size_t n = 20 + 2 * (h->nlmsg_len - 16);
        text[n++] = '\n';
        nft_fixture_record(text, n);
    }
}

int socket(int family, int type, int protocol)
{
    CHECK(family == AF_NETLINK && type == (SOCK_RAW | SOCK_CLOEXEC));
    CHECK(protocol == NETLINK_NETFILTER);
    return NFT_FIXTURE_FD;
}
int bind(int fd, const struct sockaddr *addr, socklen_t len)
{
    CHECK(fd == NFT_FIXTURE_FD && addr && len);
    return 0;
}
int setsockopt(int fd, int level, int option, const void *value, socklen_t len)
{
    CHECK(fd == NFT_FIXTURE_FD && level == SOL_SOCKET && option == SO_RCVTIMEO && value && len);
    return 0;
}
int close(int fd)
{
    return fd == NFT_FIXTURE_FD ? 0 : (int)syscall(SYS_close, fd);
}
/* The reverse-path sysctl is the host's; the pinned run writes it to /dev/null. */
int open(const char *path, int flags, ...)
{
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = va_arg(ap, mode_t);
        va_end(ap);
    }
    if (!strcmp(path, "/proc/sys/net/ipv4/conf/all/src_valid_mark"))
        path = "/dev/null";
    return (int)syscall(SYS_openat, AT_FDCWD, path, flags, mode);
}
/* A query: one message, answered at once. */
ssize_t sendto(int fd, const void *data, size_t len, int flags, const struct sockaddr *addr,
               socklen_t addrlen)
{
    CHECK(fd == NFT_FIXTURE_FD && !flags && addr && addrlen);
    nft_fixture_record_messages(data, len);
    nft_fixture_replies_len = nft_fixture_replies_read = 0;
    const struct nlmsghdr *h = data;
    int error = nft_fixture_apply(h);
    if (error || (h->nlmsg_flags & NLM_F_DUMP) != NLM_F_DUMP) {
        nft_fixture_replies_len = 0;
        nft_fixture_reply_error(h, error);
    }
    return (ssize_t)len;
}
/* A transaction: begin, operations, end. A failed operation aborts all of them. */
ssize_t sendmsg(int fd, const struct msghdr *msg, int flags)
{
    CHECK(fd == NFT_FIXTURE_FD && !flags);
    static uint8_t batch[sizeof(struct netlink_batch) + 64];
    size_t size = 0;
    for (size_t i = 0; i < (size_t)msg->msg_iovlen; i++) {
        CHECK(size + msg->msg_iov[i].iov_len <= sizeof batch);
        memcpy(batch + size, msg->msg_iov[i].iov_base, msg->msg_iov[i].iov_len);
        size += msg->msg_iov[i].iov_len;
    }
    nft_fixture_record_messages(batch, size);
    nft_fixture_replies_len = nft_fixture_replies_read = 0;
    nft_fixture_saved = nft_fixture_kernel;
    size_t left = size;
    for (const struct nlmsghdr *h = (const void *)batch; NLMSG_OK(h, left);
         h = NLMSG_NEXT(h, left)) {
        if (h->nlmsg_type == NFT_FIXTURE_BATCH_BEGIN || h->nlmsg_type == NFT_FIXTURE_BATCH_END)
            continue;
        int error = nft_fixture_apply(h);
        if (error) {
            nft_fixture_kernel = nft_fixture_saved;
            nft_fixture_replies_len = 0;
            nft_fixture_reply_error(h, error);
            break;
        }
        if (h->nlmsg_flags & NLM_F_ACK)
            nft_fixture_reply_error(h, 0);
    }
    return (ssize_t)size;
}
ssize_t recvfrom(int fd, void *data, size_t len, int flags, struct sockaddr *addr,
                 socklen_t *addrlen)
{
    CHECK(fd == NFT_FIXTURE_FD && (flags & MSG_TRUNC));
    memset(addr, 0, *addrlen);
    size_t n = 0;
    while (nft_fixture_replies_read + n < nft_fixture_replies_len) {
        const struct nlmsghdr *h =
            (const void *)(nft_fixture_replies + nft_fixture_replies_read + n);
        if (n + NLMSG_ALIGN(h->nlmsg_len) > len)
            break;
        n += NLMSG_ALIGN(h->nlmsg_len);
    }
    if (!n) {
        errno = EAGAIN;
        return -1;
    }
    memcpy(data, nft_fixture_replies + nft_fixture_replies_read, n);
    nft_fixture_replies_read += n;
    return (ssize_t)n;
}

#endif
