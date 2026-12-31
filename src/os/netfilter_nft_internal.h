/* Native nftables rules and their bounded encode/match interpreter. */
#ifndef SUBSCALE_NETFILTER_NFT_INTERNAL_H
#define SUBSCALE_NETFILTER_NFT_INTERNAL_H
#include "base/netaddr.h"
#include "base/netlink.h"
#include "os/netfilter_internal.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
/* nf_tables UAPI numbers (linux/netfilter/nfnetlink.h and nf_tables.h), which musl sysroots
 * lack, as base/netlink.h holds rtnetlink's. */
enum {
    NFNL_SUBSYS_NFTABLES = 10,
    NFT_MSG_NEWTABLE = 0,
    NFT_MSG_GETTABLE = 1,
    NFT_MSG_DELTABLE = 2,
    NFT_MSG_NEWCHAIN = 3,
    NFT_MSG_GETCHAIN = 4,
    NFT_MSG_DELCHAIN = 5,
    NFT_MSG_NEWRULE = 6,
    NFT_MSG_GETRULE = 7,
    NFT_MSG_DELRULE = 8,
    NFTA_TABLE_NAME = 1,
    NFTA_CHAIN_NAME = 3,
    NFTA_CHAIN_HOOK = 4,
    NFTA_CHAIN_POLICY = 5,
    NFTA_CHAIN_TYPE = 7,
    NFTA_HOOK_HOOKNUM = 1,
    NFTA_HOOK_PRIORITY = 2,
    NFTA_RULE_CHAIN = 2,
    NFTA_RULE_HANDLE = 3,
    NFTA_RULE_EXPRESSIONS = 4,
    NFTA_RULE_POSITION = 6,
    NFTA_RULE_USERDATA = 7,
    NLA_TYPE_MASK = 0x3fff,
    NF_INET_PRE_ROUTING = 0,
    NF_INET_LOCAL_IN = 1,
    NF_INET_FORWARD = 2,
    NF_INET_LOCAL_OUT = 3,
    NF_INET_POST_ROUTING = 4,
    NF_ACCEPT = 1,
    NFTA_LIST_ELEM = 1,
    NFTA_EXPR_NAME = 1,
    NFTA_EXPR_DATA = 2,
    NFTA_DATA_VALUE = 1,
    NFTA_DATA_VERDICT = 2,
    NFTA_VERDICT_CODE = 1,
    NFTA_VERDICT_CHAIN = 2,
    NFTA_IMMEDIATE_DREG = 1,
    NFTA_IMMEDIATE_DATA = 2,
    NFTA_CMP_SREG = 1,
    NFTA_CMP_OP = 2,
    NFTA_CMP_DATA = 3,
    NFTA_BITWISE_SREG = 1,
    NFTA_BITWISE_DREG = 2,
    NFTA_BITWISE_LEN = 3,
    NFTA_BITWISE_MASK = 4,
    NFTA_BITWISE_XOR = 5,
    NFTA_META_DREG = 1,
    NFTA_META_KEY = 2,
    NFTA_META_SREG = 3,
    NFTA_CT_DREG = 1,
    NFTA_CT_KEY = 2,
    NFTA_CT_SREG = 4,
    NFTA_PAYLOAD_DREG = 1,
    NFTA_PAYLOAD_BASE = 2,
    NFTA_PAYLOAD_OFFSET = 3,
    NFTA_PAYLOAD_LEN = 4,
    NFTA_COUNTER_BYTES = 1,
    NFTA_COUNTER_PACKETS = 2,
    NFT_REG_VERDICT = 0,
    NFT_REG_1 = 1,
    NFT_CMP_EQ = 0,
    NFT_CMP_NEQ = 1,
    NFT_META_MARK = 3,
    NFT_META_IIFNAME = 6,
    NFT_META_OIFNAME = 7,
    NFT_META_L4PROTO = 16,
    NFT_CT_STATE = 0,
    NFT_CT_MARK = 3,
    NFT_PAYLOAD_NETWORK_HEADER = 1,
    NFT_PAYLOAD_TRANSPORT_HEADER = 2,
    /* NF_CT_STATE_BIT of established and related, of new, and the untracked bit. */
    NF_CT_STATE_ESTABLISHED_BIT = 2,
    NF_CT_STATE_RELATED_BIT = 4,
    NF_CT_STATE_NEW_BIT = 8,
    NF_CT_STATE_UNTRACKED_BIT = 64,
    NFT_JUMP = -3,
    NFT_RETURN = -5,
    NF_DROP = 0
};
/* The netlink message type of nf_tables message msg. */
#define NFT_TYPE(msg) ((NFNL_SUBSYS_NFTABLES << 8) | (msg))
/* Start nf_tables message msg for family in the shared netlink buffer, with its
 * NFTA_*_TABLE attribute (always attribute 1) when table is not NULL. */
void netfilter_nft_message(unsigned msg, unsigned flags, unsigned family, const char *table);
/* The first three kinds are the jumps into Tailscale's chains, in chain order. */
enum netfilter_nft_kind {
    NFT_HOOK_INPUT = NETFILTER_INPUT,
    NFT_HOOK_FORWARD = NETFILTER_FORWARD,
    NFT_HOOK_POSTROUTING = NETFILTER_POSTROUTING,
    NFT_INPUT,
    NFT_MARK,
    NFT_MARK_ACCEPT,
    NFT_CGNAT_FORWARD,
    NFT_FORWARD,
    NFT_LOOPBACK,
    NFT_PORT,
    NFT_SNAT,
    NFT_STATEFUL,
    NFT_CHROME,
    NFT_CGNAT,
    NFT_CGNAT_RETURN,
    NFT_RESTORE,
    NFT_SAVE
};
enum netfilter_nft_op {
    NFT_APPEND,
    NFT_INSERT,
    NFT_DELETE,
    NFT_ENSURE
};
/* The rule kind that jumps from chain c's parent into c. */
static inline enum netfilter_nft_kind netfilter_nft_hook(enum netfilter_chain c)
{
    return (enum netfilter_nft_kind)c;
}
struct netfilter_nft_rule {
    enum netfilter_nft_kind kind;
    unsigned family;
    const char *tun;
    const struct netprefix *addr;
    uint16_t port;
};
/* The cursor borrows a reply, or writes directly to the shared netlink buffer.
 * No expression buffer: the same interpreter encodes and compares attributes. */
struct netfilter_nft_cursor {
    const struct rtattr *attrs;
    size_t size, offset;
};
struct netfilter_nft_builder {
    struct netfilter_nft_cursor stack[8];
    unsigned depth;
    bool matching, equal;
};
/* Attributes are borrowed, and validated before returning them. */
const struct rtattr *netfilter_nft_encode_attr(const void *data, size_t size, unsigned type);
void netfilter_nft_encode_begin(struct netfilter_nft_builder *b, unsigned type);
void netfilter_nft_encode_end(struct netfilter_nft_builder *b);
void netfilter_nft_encode_value(struct netfilter_nft_builder *b, unsigned type, const void *p,
                                size_t n);
void netfilter_nft_encode_u32(struct netfilter_nft_builder *b, unsigned type, uint32_t value);
/* Run the reference expression recipe against the selected writer or matcher. */
void netfilter_nft_expr_build(struct netfilter_nft_builder *b,
                              const struct netfilter_nft_rule *rule);
/* Send the shared netlink request alone as one nf_tables transaction. */
int netfilter_nft_exchange(int fd);
/* Begin a non-nested caller-owned transaction; commit discards it on error. */
void netfilter_nft_begin(struct netlink_batch *batch);
int netfilter_nft_commit(int error);
/* Return 0 or positive errno. Mutations join the active transaction, if any. */
int netfilter_nft_rule(const struct netfilter_nft_rule *rule, enum netfilter_nft_op op);
/* A base chain's type, hook and priority, which the reference creates with an accept policy. */
struct netfilter_nft_base {
    const char *type;
    unsigned hook;
    int priority;
};
/* Start an NFT_MSG_NEWCHAIN request with flags for chain name in table; base is NULL for a
 * regular chain. */
void netfilter_nft_chain_message(unsigned flags, unsigned family, const char *table,
                                 const char *name, const struct netfilter_nft_base *base);
int netfilter_nft_chains(unsigned family);
/* The two steps of tearing down one of Tailscale's chains: flush its rules, then delete it. */
enum netfilter_teardown {
    NETFILTER_FLUSH,
    NETFILTER_DELETE
};
int netfilter_nft_teardown(unsigned family, enum netfilter_chain c, enum netfilter_teardown step);
int netfilter_nft_mangle(unsigned family);
void netfilter_nft_cleanup(void);
#endif
