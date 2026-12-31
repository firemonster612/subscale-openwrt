/* Program and reconcile nf_tables objects using the shared netlink buffer.
 * Ported from Tailscale util/linuxfw/nftables_runner.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/netlink.h"
#include "os/netfilter_internal.h"
#include "os/netfilter_nft_internal.h"
#include <errno.h>
#include <netinet/in.h>
#include <stdint.h>
#include <string.h>
#include <sys/uio.h> // IWYU pragma: keep -- struct iovec; musl defines it in bits/alltypes.h.
#include <unistd.h>

void netfilter_nft_message(unsigned msg, unsigned flags, unsigned family, const char *table)
{
    struct nlmsghdr *h = netlink_message(NFT_TYPE(msg), flags, 4);
    uint8_t *payload = NLMSG_DATA(h); /* struct nfgenmsg: family, version 0, resource 0 */
    payload[0] = (uint8_t)family;
    if (table)
        netlink_attr(NFTA_TABLE_NAME, table, strlen(table) + 1);
}

/* nfnetlink's transaction framing (linux/netfilter/nfnetlink.h): nf_tables takes changes,
 * even a single one, only between a begin and an end message for its subsystem. */
enum {
    NFNL_MSG_BATCH_BEGIN = 16,
    NFNL_MSG_BATCH_END = 17
};
struct nfnl_batch_message {
    struct nlmsghdr h;
    uint8_t family, version;
    uint16_t res_id; /* the subsystem, big-endian */
};
/* Sends count operations, size bytes numbered from the first one's sequence, between begin
 * and end messages with that number, and waits for their ACKs. The operations stay where they
 * are, so the shared buffer needs no room for the framing. */
static int transaction(int fd, const struct nlmsghdr *operations, size_t size, unsigned count)
{
    uint32_t seq = operations->nlmsg_seq;
    struct nfnl_batch_message begin = {
        .h = {sizeof begin, NFNL_MSG_BATCH_BEGIN, NLM_F_REQUEST, seq, 0},
        .res_id = htons(NFNL_SUBSYS_NFTABLES),
    };
    struct nfnl_batch_message end = begin;
    end.h.nlmsg_type = NFNL_MSG_BATCH_END;
    // NOLINTNEXTLINE(misc-include-cleaner) -- musl defines struct iovec in bits/alltypes.h.
    const struct iovec parts[] = {
        {&begin, sizeof begin}, {(void *)operations, size}, {&end, sizeof end}};
    return netlink_exchange_acked(fd, parts, sizeof parts / sizeof parts[0], seq, count);
}

int netfilter_nft_exchange(int fd)
{
    const struct nlmsghdr *request = netlink_request();
    if (!request)
        return EMSGSIZE;
    return transaction(fd, request, request->nlmsg_len, 1);
}

/* Numbers the queued operations from 1 and commits them as one transaction. */
static int commit_batch(int fd, struct netlink_batch *batch)
{
    if (!batch->size)
        return 0;
    size_t left = batch->size;
    unsigned count = 0;
    for (struct nlmsghdr *h = (void *)batch->data; NLMSG_OK(h, left); h = NLMSG_NEXT(h, left))
        h->nlmsg_seq = ++count;
    return transaction(fd, (void *)batch->data, batch->size, count);
}

static struct netlink_batch *nft_batch;

void netfilter_nft_begin(struct netlink_batch *batch)
{
    batch->size = 0;
    nft_batch = batch;
}

int netfilter_nft_commit(int error)
{
    struct netlink_batch *batch = nft_batch;
    nft_batch = NULL;
    if (error)
        return error;
    int fd;
    error = netlink_open_protocol(NETLINK_NETFILTER, &fd);
    if (error)
        return error;
    error = batch ? commit_batch(fd, batch) : netfilter_nft_exchange(fd);
    close(fd);
    return error;
}

static int mutate(void)
{
    if (nft_batch)
        return netlink_batch_add(nft_batch);
    return netfilter_nft_commit(0);
}

static int query(int (*visit)(struct nlmsghdr *, void *), void *ctx)
{
    int fd;
    int error = netlink_open_protocol(NETLINK_NETFILTER, &fd);
    if (error)
        return error;
    error = netlink_exchange(fd, visit, ctx);
    close(fd);
    return error;
}

static int chain_exists(unsigned family, const char *table, const char *name)
{
    netfilter_nft_message(NFT_MSG_GETCHAIN, 0, family, table);
    netlink_attr(NFTA_CHAIN_NAME, name, strlen(name) + 1);
    return query(NULL, NULL);
}

static const char *table_for(enum netfilter_nft_kind kind)
{
    if (kind == NFT_RESTORE || kind == NFT_SAVE)
        return "mangle";
    if (kind == NFT_SNAT || kind == NFT_HOOK_POSTROUTING)
        return "nat";
    return "filter";
}

static const char *chain_for(enum netfilter_nft_kind kind)
{
    if (kind <= NFT_HOOK_POSTROUTING)
        return netfilter_chains[kind].parent;
    if (kind == NFT_RESTORE || kind == NFT_SAVE)
        return kind == NFT_RESTORE ? "PREROUTING" : "OUTPUT";
    if (kind == NFT_SNAT)
        return netfilter_chains[NETFILTER_POSTROUTING].name;
    return (kind >= NFT_MARK && kind <= NFT_FORWARD) || kind == NFT_STATEFUL
        ? netfilter_chains[NETFILTER_FORWARD].name
        : netfilter_chains[NETFILTER_INPUT].name;
}

static const char *comment_for(enum netfilter_nft_kind kind)
{
    if (kind == NFT_RESTORE)
        return "ts-connmark-restore";
    if (kind == NFT_SAVE)
        return "ts-connmark-save";
    return NULL;
}

struct lookup {
    const struct netfilter_nft_rule *rule;
    uint64_t handle;
};

static int find_rule(struct nlmsghdr *h, void *ctx)
{
    struct lookup *lookup = ctx;
    if (h->nlmsg_type != NFT_TYPE(NFT_MSG_NEWRULE) || h->nlmsg_len < NLMSG_LENGTH(4) ||
        lookup->handle)
        return 0;
    const uint8_t *payload = NLMSG_DATA(h);
    const uint8_t *attrs = payload + 4;
    size_t size = h->nlmsg_len - NLMSG_LENGTH(4);
    const struct rtattr *expr = netfilter_nft_encode_attr(attrs, size, NFTA_RULE_EXPRESSIONS);
    const struct rtattr *handle = netfilter_nft_encode_attr(attrs, size, NFTA_RULE_HANDLE);
    if (!expr || !handle || RTA_PAYLOAD(handle) != 8)
        return 0;
    const char *comment = comment_for(lookup->rule->kind);
    if (comment) {
        const struct rtattr *a = netfilter_nft_encode_attr(attrs, size, NFTA_RULE_USERDATA);
        if (!a || RTA_PAYLOAD(a) != strlen(comment) ||
            memcmp(RTA_DATA(a), comment, strlen(comment)) != 0)
            return 0;
    } else {
        struct netfilter_nft_builder b = {.matching = true, .equal = true};
        b.stack[0].attrs = RTA_DATA(expr);
        b.stack[0].size = RTA_PAYLOAD(expr);
        netfilter_nft_expr_build(&b, lookup->rule);
        if (!b.equal || b.stack[0].size)
            return 0;
    }
    memcpy(&lookup->handle, RTA_DATA(handle), sizeof lookup->handle);
    return 0;
}

static int find(const struct netfilter_nft_rule *r, uint64_t *handle)
{
    int error = chain_exists(r->family, table_for(r->kind), chain_for(r->kind));
    if (error)
        return error;
    netfilter_nft_message(NFT_MSG_GETRULE, NLM_F_DUMP, r->family, table_for(r->kind));
    const char *chain = chain_for(r->kind);
    netlink_attr(NFTA_RULE_CHAIN, chain, strlen(chain) + 1);
    struct lookup lookup = {.rule = r};
    error = query(find_rule, &lookup);
    *handle = lookup.handle; /* Opaque network-order bytes, reused in DELRULE/POSITION. */
    return error;
}

int netfilter_nft_rule(const struct netfilter_nft_rule *r, enum netfilter_nft_op op)
{
    uint64_t handle = 0;
    if (op == NFT_DELETE || op == NFT_ENSURE) {
        int error = find(r, &handle);
        if (error == ENOENT && r->kind >= NFT_RESTORE)
            error = 0;
        if (error || (op == NFT_DELETE ? !handle : !!handle))
            return error;
    }
    if (r->kind == NFT_STATEFUL && op != NFT_DELETE) {
        struct netfilter_nft_rule accept = *r;
        accept.kind = NFT_FORWARD;
        int error = find(&accept, &handle);
        if (error || !handle)
            return error ? error : ENOENT;
    }
    unsigned flags = NLM_F_ACK;
    if (op != NFT_DELETE)
        flags |= NLM_F_CREATE | (op == NFT_APPEND ? NLM_F_APPEND : 0);
    netfilter_nft_message(op == NFT_DELETE ? NFT_MSG_DELRULE : NFT_MSG_NEWRULE, flags, r->family,
                          table_for(r->kind));
    const char *chain = chain_for(r->kind);
    netlink_attr(NFTA_RULE_CHAIN, chain, strlen(chain) + 1);
    if (handle)
        netlink_attr(op == NFT_DELETE ? NFTA_RULE_HANDLE : NFTA_RULE_POSITION, &handle,
                     sizeof handle);
    if (op != NFT_DELETE) {
        const char *comment = comment_for(r->kind);
        if (comment)
            netlink_attr(NFTA_RULE_USERDATA, comment, strlen(comment));
        size_t nest = netlink_nest(NFTA_RULE_EXPRESSIONS);
        struct netfilter_nft_builder b = {0};
        netfilter_nft_expr_build(&b, r);
        netlink_end(nest);
    }
    return mutate();
}

void netfilter_nft_chain_message(unsigned flags, unsigned family, const char *table,
                                 const char *name, const struct netfilter_nft_base *base)
{
    netfilter_nft_message(NFT_MSG_NEWCHAIN, flags, family, table);
    netlink_attr(NFTA_CHAIN_NAME, name, strlen(name) + 1);
    if (!base)
        return;
    netlink_attr(NFTA_CHAIN_TYPE, base->type, strlen(base->type) + 1);
    size_t nest = netlink_nest(NFTA_CHAIN_HOOK);
    uint32_t value = htonl(base->hook);
    netlink_attr(NFTA_HOOK_HOOKNUM, &value, sizeof value);
    value = htonl((unsigned)base->priority);
    netlink_attr(NFTA_HOOK_PRIORITY, &value, sizeof value);
    netlink_end(nest);
    value = htonl(NF_ACCEPT);
    netlink_attr(NFTA_CHAIN_POLICY, &value, sizeof value);
}

static int chain(unsigned family, const char *table, const char *name,
                 const struct netfilter_nft_base *base)
{
    /* Preserve vendor priorities/policies on existing conventional chains. */
    int error = chain_exists(family, table, name);
    if (error != ENOENT)
        return error;
    netfilter_nft_chain_message(NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, family, table, name, base);
    error = mutate();
    return error == EEXIST ? 0 : error;
}

static int table(unsigned family, const char *name)
{
    netfilter_nft_message(NFT_MSG_NEWTABLE, NLM_F_ACK | NLM_F_CREATE, family, name);
    return mutate();
}

int netfilter_nft_teardown(unsigned family, enum netfilter_chain c, enum netfilter_teardown step)
{
    bool remove = step == NETFILTER_DELETE;
    const char *name = netfilter_chains[c].name;
    netfilter_nft_message(remove ? NFT_MSG_DELCHAIN : NFT_MSG_DELRULE, NLM_F_ACK, family,
                          netfilter_chains[c].table);
    netlink_attr(remove ? NFTA_CHAIN_NAME : NFTA_RULE_CHAIN, name, strlen(name) + 1);
    return mutate();
}

static int parent_chain(unsigned family, enum netfilter_chain c)
{
    const struct netfilter_chain_info *info = &netfilter_chains[c];
    struct netfilter_nft_base base = {info->table, info->hook, info->priority};
    return chain(family, info->table, info->parent, &base);
}

static int own_chain(unsigned family, enum netfilter_chain c)
{
    return chain(family, netfilter_chains[c].table, netfilter_chains[c].name, NULL);
}

/* In the reference's order: each table, its built-in chains, then Tailscale's in it. */
int netfilter_nft_chains(unsigned family)
{
    int error = table(family, netfilter_chains[NETFILTER_FORWARD].table);
    if (!error)
        error = parent_chain(family, NETFILTER_FORWARD);
    if (!error)
        error = parent_chain(family, NETFILTER_INPUT);
    if (!error)
        error = own_chain(family, NETFILTER_FORWARD);
    if (!error)
        error = own_chain(family, NETFILTER_INPUT);
    if (!error)
        error = table(family, netfilter_chains[NETFILTER_POSTROUTING].table);
    if (!error)
        error = parent_chain(family, NETFILTER_POSTROUTING);
    if (!error)
        error = own_chain(family, NETFILTER_POSTROUTING);
    for (enum netfilter_chain c = 0; c < NETFILTER_CHAINS && !error; c++) {
        error = netfilter_nft_teardown(family, c, NETFILTER_FLUSH);
        if (error == ENOENT)
            error = 0;
    }
    return error;
}

int netfilter_nft_mangle(unsigned family)
{
    int error = table(family, "mangle");
    if (!error)
        error = chain(family, "mangle", "PREROUTING",
                      &(struct netfilter_nft_base){"filter", NF_INET_PRE_ROUTING, -150});
    if (!error)
        error = chain(family, "mangle", "OUTPUT",
                      &(struct netfilter_nft_base){"filter", NF_INET_LOCAL_OUT, -150});
    return error;
}
