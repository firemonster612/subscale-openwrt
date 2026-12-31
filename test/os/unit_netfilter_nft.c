/* Check bounded attribute traversal and the nftables verdict wire format. */
#include "../support/check.h"
#include "base/fmt.h"
#include "base/netlink.h"
#include "os/netfilter_nft_internal.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>

static void verdict(void)
{
    /* NFTA_EXPR_NAME=immediate, NFT_REG_VERDICT=0, NFT_JUMP=-3,
     * NFTA_VERDICT_CHAIN=ts-input, as Linux's nf_tables UAPI specifies. */
    /* Attribute headers are native-order. Integer payloads are big-endian. */
    static const struct {
        uint16_t expr[2], name[2];
        char name_text[12];
        uint16_t data[2], reg[2];
        uint8_t reg_value[4];
        uint16_t immediate[2], verdict[2], code[2];
        uint8_t code_value[4];
        uint16_t chain[2];
        char chain_text[12];
    } expected = {
        .expr = {64, 0x8001},
        .name = {14, 1},
        .name_text = "immediate",
        .data = {44, 0x8002},
        .reg = {8, 1},
        .reg_value = {0, 0, 0, 0},
        .immediate = {32, 0x8002},
        .verdict = {28, 0x8002},
        .code = {8, 1},
        .code_value = {255, 255, 255, 253},
        .chain = {13, 2},
        .chain_text = "ts-input",
    };
    struct netfilter_nft_rule rule = {.kind = NFT_HOOK_INPUT};
    struct nlmsghdr *h = netlink_message(0, 0, 0);
    struct netfilter_nft_builder b = {0};
    netfilter_nft_expr_build(&b, &rule);
    /* The recipe starts with the reference's 44-byte counter expression. */
    CHECK(h->nlmsg_len == NLMSG_LENGTH(44 + sizeof expected));
    const uint8_t *data = NLMSG_DATA(h);
    CHECK(!memcmp(data + 44, &expected, sizeof expected));
    b = (struct netfilter_nft_builder){.matching = true, .equal = true};
    b.stack[0].attrs = (const void *)data;
    b.stack[0].size = h->nlmsg_len - sizeof *h;
    netfilter_nft_expr_build(&b, &rule);
    CHECK(b.equal && !b.stack[0].size);
    rule.kind = NFT_HOOK_FORWARD;
    b = (struct netfilter_nft_builder){.matching = true, .equal = true};
    b.stack[0].attrs = (const void *)data;
    b.stack[0].size = h->nlmsg_len - sizeof *h;
    netfilter_nft_expr_build(&b, &rule);
    CHECK(!b.equal);
}

/* A request whose attribute did not fit is refused before anything is sent: fd -1 is never
 * used. */
static void oversized(void)
{
    static const uint8_t value[NETLINK_DATAGRAM_MAX];
    netlink_message(0, 0, 0);
    netlink_attr(1, value, sizeof value);
    CHECK(netfilter_nft_exchange(-1) == EMSGSIZE);
}

int main(void)
{
    struct rtattr bad = {.rta_len = 3, .rta_type = 1};
    CHECK(!netfilter_nft_encode_attr(&bad, sizeof bad, 1));
    bad.rta_len = 8;
    CHECK(!netfilter_nft_encode_attr(&bad, sizeof bad, 1));
    bad.rta_len = 4;
    CHECK(netfilter_nft_encode_attr(&bad, sizeof bad, 1) == &bad);
    verdict();
    oversized();
    fd_printf(1, "size struct netfilter_nft_rule: %zu bytes\n", sizeof(struct netfilter_nft_rule));
    fd_printf(1, "size struct netfilter_nft_builder: %zu bytes\n",
              sizeof(struct netfilter_nft_builder));
    fd_printf(1, "size struct netfilter_nft_cursor: %zu bytes\n",
              sizeof(struct netfilter_nft_cursor));
    fd_printf(1, "size struct netlink_batch: %zu bytes\n", sizeof(struct netlink_batch));
    return 0;
}
