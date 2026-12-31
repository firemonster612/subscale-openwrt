/* Reference linuxfw expression recipes, shared by encoding and reconciliation.
 * Ported from Tailscale util/linuxfw/nftables_runner.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/netaddr.h"
#include "base/sock.h"
#include "os/netfilter_internal.h"
#include "os/netfilter_nft_internal.h"
#include <netinet/in.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

/* Offsets of the fields the rules compare, in the IPv4, IPv6 and UDP headers. */
enum {
    IPV4_SOURCE = 12,
    IPV6_SOURCE = 8,
    UDP_DESTINATION_PORT = 2
};

static void expression(struct netfilter_nft_builder *b, const char *name)
{
    netfilter_nft_encode_begin(b, NFTA_LIST_ELEM);
    netfilter_nft_encode_value(b, NFTA_EXPR_NAME, name, strlen(name) + 1);
    netfilter_nft_encode_begin(b, NFTA_EXPR_DATA);
}

static void finish(struct netfilter_nft_builder *b)
{
    netfilter_nft_encode_end(b);
    netfilter_nft_encode_end(b);
}

static void data(struct netfilter_nft_builder *b, unsigned type, const void *p, size_t n)
{
    netfilter_nft_encode_begin(b, type);
    netfilter_nft_encode_value(b, NFTA_DATA_VALUE, p, n);
    netfilter_nft_encode_end(b);
}

static void compare(struct netfilter_nft_builder *b, unsigned op, const void *p, size_t n)
{
    expression(b, "cmp");
    netfilter_nft_encode_u32(b, NFTA_CMP_SREG, NFT_REG_1);
    netfilter_nft_encode_u32(b, NFTA_CMP_OP, op);
    data(b, NFTA_CMP_DATA, p, n);
    finish(b);
}

static void bitwise(struct netfilter_nft_builder *b, uint32_t mask, uint32_t xor)
{
    expression(b, "bitwise");
    netfilter_nft_encode_u32(b, NFTA_BITWISE_SREG, NFT_REG_1);
    netfilter_nft_encode_u32(b, NFTA_BITWISE_DREG, NFT_REG_1);
    netfilter_nft_encode_u32(b, NFTA_BITWISE_LEN, sizeof mask);
    data(b, NFTA_BITWISE_MASK, &mask, sizeof mask);
    data(b, NFTA_BITWISE_XOR, &xor, sizeof xor);
    finish(b);
}

/* Load meta key into register 1 (NFTA_META_DREG), or set it from there (NFTA_META_SREG). */
static void meta(struct netfilter_nft_builder *b, unsigned key, unsigned direction)
{
    expression(b, "meta");
    netfilter_nft_encode_u32(b, NFTA_META_KEY, key);
    netfilter_nft_encode_u32(b, direction, NFT_REG_1);
    finish(b);
}

/* Load conntrack key into register 1 (NFTA_CT_DREG), or set it from there (NFTA_CT_SREG). */
static void ct(struct netfilter_nft_builder *b, unsigned key, unsigned direction)
{
    expression(b, "ct");
    netfilter_nft_encode_u32(b, NFTA_CT_KEY, key);
    netfilter_nft_encode_u32(b, direction, NFT_REG_1);
    finish(b);
}

static void payload(struct netfilter_nft_builder *b, unsigned base, unsigned off, unsigned len)
{
    expression(b, "payload");
    netfilter_nft_encode_u32(b, NFTA_PAYLOAD_DREG, NFT_REG_1);
    netfilter_nft_encode_u32(b, NFTA_PAYLOAD_BASE, base);
    netfilter_nft_encode_u32(b, NFTA_PAYLOAD_OFFSET, off);
    netfilter_nft_encode_u32(b, NFTA_PAYLOAD_LEN, len);
    finish(b);
}

static void counter(struct netfilter_nft_builder *b)
{
    expression(b, "counter");
    if (!b->matching) {
        uint64_t zero = 0;
        netfilter_nft_encode_value(b, NFTA_COUNTER_BYTES, &zero, sizeof zero);
        netfilter_nft_encode_value(b, NFTA_COUNTER_PACKETS, &zero, sizeof zero);
    }
    finish(b);
}

static void verdict(struct netfilter_nft_builder *b, int code, const char *chain)
{
    expression(b, "immediate");
    netfilter_nft_encode_u32(b, NFTA_IMMEDIATE_DREG, NFT_REG_VERDICT);
    netfilter_nft_encode_begin(b, NFTA_IMMEDIATE_DATA);
    netfilter_nft_encode_begin(b, NFTA_DATA_VERDICT);
    netfilter_nft_encode_u32(b, NFTA_VERDICT_CODE, (uint32_t)code);
    if (chain)
        netfilter_nft_encode_value(b, NFTA_VERDICT_CHAIN, chain, strlen(chain) + 1);
    netfilter_nft_encode_end(b);
    netfilter_nft_encode_end(b);
    finish(b);
}

/* Compare the interface name meta key holds with tun, by op. */
static void interface(struct netfilter_nft_builder *b, unsigned key, unsigned op, const char *tun)
{
    meta(b, key, NFTA_META_DREG);
    compare(b, op, tun, strlen(tun));
}

static void range(struct netfilter_nft_builder *b, unsigned chrome)
{
    struct netprefix p = netfilter_cgnat_range(chrome);
    uint8_t bits[16];
    prefix_mask(bits, p.bits);
    uint32_t mask, addr;
    memcpy(&mask, bits, sizeof mask);
    memcpy(&addr, p.ip, sizeof addr);
    payload(b, NFT_PAYLOAD_NETWORK_HEADER, IPV4_SOURCE, sizeof addr);
    bitwise(b, mask, 0);
    compare(b, NFT_CMP_EQ, &addr, sizeof addr);
}

static void mark_match(struct netfilter_nft_builder *b)
{
    uint32_t mark = NETFILTER_SUBNET_MARK;
    meta(b, NFT_META_MARK, NFTA_META_DREG);
    bitwise(b, SOCK_BYPASS_MASK, 0);
    compare(b, NFT_CMP_EQ, &mark, sizeof mark);
}

/* Whether the conntrack state has any of the state bits in mask. */
static void ct_state_any(struct netfilter_nft_builder *b, uint32_t mask)
{
    uint32_t zero = 0;
    ct(b, NFT_CT_STATE, NFTA_CT_DREG);
    bitwise(b, mask, 0);
    compare(b, NFT_CMP_NEQ, &zero, sizeof zero);
}

static void connmark(struct netfilter_nft_builder *b, enum netfilter_nft_kind kind)
{
    uint32_t zero = 0;
    ct_state_any(b,
                 kind == NFT_SAVE ? NF_CT_STATE_NEW_BIT
                                  : NF_CT_STATE_ESTABLISHED_BIT | NF_CT_STATE_RELATED_BIT);
    if (kind == NFT_SAVE)
        meta(b, NFT_META_MARK, NFTA_META_DREG);
    else
        ct(b, NFT_CT_MARK, NFTA_CT_DREG);
    bitwise(b, SOCK_BYPASS_MASK, 0);
    compare(b, NFT_CMP_NEQ, &zero, sizeof zero);
    if (kind == NFT_SAVE) {
        meta(b, NFT_META_MARK, NFTA_META_DREG);
        bitwise(b, SOCK_BYPASS_MASK, 0);
        ct(b, NFT_CT_MARK, NFTA_CT_SREG);
    } else {
        meta(b, NFT_META_MARK, NFTA_META_SREG);
    }
}

static void match(struct netfilter_nft_builder *b, const struct netfilter_nft_rule *r)
{
    switch (r->kind) {
    case NFT_INPUT:
    case NFT_MARK:
        interface(b, NFT_META_IIFNAME, NFT_CMP_EQ, r->tun);
        break;
    case NFT_FORWARD:
    case NFT_STATEFUL:
        interface(b, NFT_META_OIFNAME, NFT_CMP_EQ, r->tun);
        break;
    case NFT_CHROME:
    case NFT_CGNAT:
    case NFT_CGNAT_RETURN:
        interface(b, NFT_META_IIFNAME, NFT_CMP_NEQ, r->tun);
        range(b, r->kind == NFT_CHROME);
        break;
    case NFT_CGNAT_FORWARD:
        interface(b, NFT_META_OIFNAME, NFT_CMP_EQ, r->tun);
        range(b, 0);
        break;
    case NFT_LOOPBACK:
        interface(b, NFT_META_IIFNAME, NFT_CMP_EQ, "lo");
        payload(b, NFT_PAYLOAD_NETWORK_HEADER, r->family == AF_INET ? IPV4_SOURCE : IPV6_SOURCE,
                netaddr_ip_len((int)r->family));
        compare(b, NFT_CMP_EQ, r->addr->ip, netaddr_ip_len((int)r->family));
        break;
    case NFT_PORT: {
        uint8_t udp = IPPROTO_UDP;
        uint16_t port = htons(r->port);
        meta(b, NFT_META_L4PROTO, NFTA_META_DREG);
        compare(b, NFT_CMP_EQ, &udp, sizeof udp);
        payload(b, NFT_PAYLOAD_TRANSPORT_HEADER, UDP_DESTINATION_PORT, sizeof port);
        compare(b, NFT_CMP_EQ, &port, sizeof port);
        break;
    }
    case NFT_SNAT:
    case NFT_MARK_ACCEPT:
        mark_match(b);
        break;
    default:
        break;
    }
}

void netfilter_nft_expr_build(struct netfilter_nft_builder *b, const struct netfilter_nft_rule *r)
{
    if (r->kind == NFT_RESTORE || r->kind == NFT_SAVE) {
        connmark(b, r->kind);
        return;
    }
    match(b, r);
    if (r->kind == NFT_STATEFUL)
        ct_state_any(b,
                     ~(uint32_t)(NF_CT_STATE_ESTABLISHED_BIT | NF_CT_STATE_RELATED_BIT |
                                 NF_CT_STATE_UNTRACKED_BIT));
    counter(b);
    switch (r->kind) {
    case NFT_HOOK_INPUT:
    case NFT_HOOK_FORWARD:
    case NFT_HOOK_POSTROUTING:
        verdict(b, NFT_JUMP, netfilter_chains[r->kind].name);
        break;
    case NFT_MARK:
        meta(b, NFT_META_MARK, NFTA_META_DREG);
        bitwise(b, ~(uint32_t)SOCK_BYPASS_MASK, NETFILTER_SUBNET_MARK);
        meta(b, NFT_META_MARK, NFTA_META_SREG);
        break;
    case NFT_SNAT:
        expression(b, "masq");
        finish(b);
        break;
    case NFT_CHROME:
    case NFT_CGNAT_RETURN:
        verdict(b, NFT_RETURN, NULL);
        break;
    case NFT_CGNAT:
    case NFT_CGNAT_FORWARD:
    case NFT_STATEFUL:
        verdict(b, NF_DROP, NULL);
        break;
    default:
        verdict(b, NF_ACCEPT, NULL);
        break;
    }
}
