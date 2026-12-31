/* Encode nested nftables attributes or compare a recipe against a kernel rule.
 * Attribute order is immaterial except for the ordered expression list. */
#include "base/netlink.h"
#include "os/netfilter_nft_internal.h"
#include <netinet/in.h>
#include <stdint.h>
#include <string.h>

const struct rtattr *netfilter_nft_encode_attr(const void *data, size_t size, unsigned type)
{
    for (const struct rtattr *a = data; RTA_OK(a, size); a = RTA_NEXT(a, size))
        if ((a->rta_type & NLA_TYPE_MASK) == type)
            return a;
    return NULL;
}

void netfilter_nft_encode_begin(struct netfilter_nft_builder *b, unsigned type)
{
    struct netfilter_nft_cursor next = {0};
    if (!b->matching) {
        next.offset = netlink_nest(type);
    } else {
        struct netfilter_nft_cursor *current = &b->stack[b->depth];
        const struct rtattr *a = netfilter_nft_encode_attr(current->attrs, current->size, type);
        if (!a) {
            b->equal = false;
        } else {
            next.attrs = RTA_DATA(a);
            next.size = RTA_PAYLOAD(a);
            /* NFTA_LIST_ELEM is repeated: consume expressions in their order. */
            if (!b->depth) {
                if (a != current->attrs) {
                    b->equal = false;
                    current->size = 0;
                } else {
                    /* The last attribute may lack its padding. */
                    size_t step = RTA_ALIGN(a->rta_len);
                    current->size = step < current->size ? current->size - step : 0;
                }
                current->attrs = (void *)((const uint8_t *)a + RTA_ALIGN(a->rta_len));
            }
        }
    }
    b->stack[++b->depth] = next;
}

void netfilter_nft_encode_end(struct netfilter_nft_builder *b)
{
    if (!b->matching)
        netlink_end(b->stack[b->depth].offset);
    b->depth--;
}

void netfilter_nft_encode_value(struct netfilter_nft_builder *b, unsigned type, const void *p,
                                size_t n)
{
    if (!b->matching) {
        netlink_attr(type, p, n);
        return;
    }
    const struct netfilter_nft_cursor *c = &b->stack[b->depth];
    const struct rtattr *a = netfilter_nft_encode_attr(c->attrs, c->size, type);
    if (!a || RTA_PAYLOAD(a) != n || memcmp(RTA_DATA(a), p, n) != 0)
        b->equal = false;
}

void netfilter_nft_encode_u32(struct netfilter_nft_builder *b, unsigned type, uint32_t value)
{
    uint32_t v = htonl(value);
    netfilter_nft_encode_value(b, type, &v, sizeof v);
}
