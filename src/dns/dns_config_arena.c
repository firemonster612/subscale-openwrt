/* Allocation for DNS snapshots and literal resolvers, and comparing two snapshots. */
#include "dns/dns.h"
#include "dns/dns_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum {
    DNS_ARENA_ALIGN = 4
};

int dns_config_init(struct dns_config *c, void *mem, size_t len)
{
    memset(c, 0, sizeof *c);
    size_t remainder = (uintptr_t)mem & (DNS_ARENA_ALIGN - 1);
    size_t pad = (DNS_ARENA_ALIGN - remainder) & (DNS_ARENA_ALIGN - 1);
    if (!mem || len < pad + DNS_ARENA_ALIGN || len - pad > UINT32_MAX)
        return DNS_OVERFLOW;
    c->mem = (uint8_t *)mem + pad;
    c->capacity = (uint32_t)(len - pad);
    c->used = DNS_ARENA_ALIGN;
    memset(c->mem, 0, DNS_ARENA_ALIGN); /* dns_str's empty string for none */
    return 0;
}
uint32_t dns_arena_alloc(struct dns_config *c, size_t n)
{
    n = (n + DNS_ARENA_ALIGN - 1) & ~(size_t)(DNS_ARENA_ALIGN - 1);
    if (n > c->capacity - c->used)
        return 0;
    uint32_t off = c->used;
    memset(c->mem + off, 0, n);
    c->used += (uint32_t)n;
    return off;
}
struct dns_text_ref dns_arena_text(struct dns_config *c, const char *s)
{
    size_t n = strlen(s) + 1;
    struct dns_text_ref r = {dns_arena_alloc(c, n)};
    if (r.off)
        memcpy(c->mem + r.off, s, n);
    return r;
}
int dns_config_set_resolver(struct dns_config *c, const char *address)
{
    struct dns_resolver_ref ref = dns_arena_new(c, resolver);
    struct dns_text_ref addr = dns_arena_text(c, address);
    if (!ref.off || !addr.off) {
        memset(c, 0, sizeof *c);
        return DNS_OVERFLOW;
    }
    dns_edit(c, ref)->addr = addr;
    c->defaults = ref;
    return 0;
}

enum {
    DNS_SNAPSHOT_AT = offsetof(struct dns_config, used)
};
/* The snapshot members end the struct with no padding, so one memcmp compares them all. */
_Static_assert(offsetof(struct dns_config, exit_dns_unavailable) + 1 == sizeof(struct dns_config),
               "keep the dns_config snapshot members last and free of padding");
int dns_config_same(const struct dns_config *a, const struct dns_config *b)
{
    return !memcmp((const uint8_t *)a + DNS_SNAPSHOT_AT, (const uint8_t *)b + DNS_SNAPSHOT_AT,
                   sizeof *a - DNS_SNAPSHOT_AT) &&
        !memcmp(a->mem, b->mem, a->used);
}
