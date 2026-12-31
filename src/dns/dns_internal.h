/* Shared internals for DNS arenas, routing and upstream resolver addresses. */
#ifndef SUBSCALE_DNS_INTERNAL_H
#define SUBSCALE_DNS_INTERNAL_H
#include "base/netaddr.h"
#include "dns/dns.h"
#include <stddef.h>
#include <stdint.h>

/* RFC 1035's longest label of a dotted name. */
enum {
    DNS_LABEL_MAX = 63
};
/* Whether ch may appear in a name we answer for or write to an OS file: not a control
 * character, a space or DEL. */
static inline int dns_name_char(unsigned char ch)
{
    return ch > ' ' && ch != 127;
}
/* Name is in suffix's DNS zone, including the zone apex. */
int dns_name_within(const char *suffix, const char *name);
/* The offset of n zeroed bytes in c's arena, or 0 when it is full. dns_arena_new allocates one
 * object of a kind and returns its typed reference. */
uint32_t dns_arena_alloc(struct dns_config *c, size_t n);
#define dns_arena_new(c, kind) \
    ((struct dns_##kind##_ref){dns_arena_alloc((c), sizeof(struct dns_##kind))})
/* A copy of s in c's arena, or none when it is full. */
struct dns_text_ref dns_arena_text(struct dns_config *c, const char *s);
/* For the builders: dns_<kind>_edit, one per object kind, and dns_edit over them: the
 * writable object r refers to, or NULL for none. */
#define DNS_OBJECT_EDIT(kind) \
    static inline struct dns_##kind *dns_##kind##_edit(struct dns_config *c, \
                                                       struct dns_##kind##_ref r) \
    { \
        void *at = r.off ? c->mem + r.off : NULL; \
        return at; \
    }
DNS_ARENA_KINDS(DNS_OBJECT_EDIT)
#undef DNS_OBJECT_EDIT
#define DNS_OBJECT_EDIT_CASE(kind) , struct dns_##kind##_ref : dns_##kind##_edit
#define dns_edit(c, ref) _Generic((ref)DNS_ARENA_KINDS(DNS_OBJECT_EDIT_CASE))((c), (ref))
struct dns_forward;
/* Select the longest resolver route, or the defaults and root zone. */
struct dns_forward dns_route_resolvers(const struct dns_config *c, const char *canon);

/* Offset of the trailing empty EDNS OPT, or zero when absent. */
size_t dns_edns_opt(const uint8_t *query, size_t len);
enum {
    DNS_EDNS_UDP_SIZE_OFFSET = 3
};

/* "https://dns.nextdns.io/" and up to 24 hex digits of a NextDNS profile. */
enum {
    DNS_DOH_PROFILE_MAX = 64
};
/* A resolver address, "ip" or "ip:port" ("[ip]:port"), as a numeric IP; never consults
 * the system's DNS. Sets port, defaulting to 53. 1 when s holds one, else 0. */
int dns_resolver_ip(const char *s, struct netaddr *ip);
/* The DoH URL of the public provider at resolver address s, or NULL. A NextDNS
 * profile-encoded IPv6 address yields its URL in profile with *only set: those
 * support DoH only, while other providers keep plain DNS as well. */
const char *dns_doh(const char *s, char profile[DNS_DOH_PROFILE_MAX], int *only);
/* Static DoH bootstrap addresses, up to cap, in the reference's IPv4-first order. */
unsigned dns_doh_ips(const char *url, struct netaddr *ips, unsigned cap);

#endif
