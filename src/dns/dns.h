/* Caller-owned MagicDNS configuration and allocation-free UDP query handling. */
#ifndef SUBSCALE_DNS_H
#define SUBSCALE_DNS_H
#include "base/netaddr.h"
#include "dns/dns_limits.h" // IWYU pragma: export
#include "netmap/netmap.h"

/* A reference to one object or string in a dns_config's arena, typed by what it refers to,
 * so dns_at returns that type and a reference to one kind passed where another is meant does
 * not compile. off counts from mem; zero is none. What a reference names stays valid until
 * the caller rebuilds the configuration. */
struct dns_text_ref {
    uint32_t off;
};
struct dns_address_ref {
    uint32_t off;
};
struct dns_host_ref {
    uint32_t off;
};
struct dns_resolver_ref {
    uint32_t off;
};
struct dns_route_ref {
    uint32_t off;
};
struct dns_search_ref {
    uint32_t off;
};
struct dns_address {
    struct dns_address_ref next;
    uint8_t ip[16], family, answer, ptr;
};
/* a's address as a netaddr, port zero. The arena keeps the compact layout: a netaddr
 * member would add its port to every address. */
static inline struct netaddr dns_address_ip(const struct dns_address *a)
{
    struct netaddr ip = {.family = a->family};
    memcpy(ip.ip, a->ip, sizeof ip.ip);
    return ip;
}
struct dns_host {
    struct dns_host_ref next;
    struct dns_text_ref name;
    struct dns_address_ref addresses;
    uint8_t extra, subdomain;
};
struct dns_resolver {
    struct dns_resolver_ref next;
    struct dns_text_ref addr;
    struct dns_address_ref bootstrap;
    uint16_t delay_ms; /* Public DoH UDP fallback: 500 ms, backups another 200 ms. */
    uint8_t use_with_exit;
#ifndef UTS_OMIT_RESOLVED
    uint8_t doh_upgrade; /* Locally generated DoH entry with a plain resolver in the list. */
#endif
};
struct dns_route {
    struct dns_route_ref next;
    struct dns_text_ref name;
    struct dns_resolver_ref resolvers;
};
struct dns_search {
    struct dns_search_ref next;
    struct dns_text_ref name;
};
/* Every object kind above, for code generated once per kind (dns_at's accessors). */
#define DNS_ARENA_KINDS(X) \
    X(address) \
    X(host) \
    X(resolver) \
    X(route) \
    X(search)
/* What a configuration asks of the OS resolver: nothing (accept-dns is off), Quad100 and
 * its routes, or that with only Quad100's IPv4 address, as the
 * force-register-magicdns-ipv4-only capability asks. */
enum dns_accept {
    DNS_ACCEPT_OFF,
    DNS_ACCEPT_ON,
    DNS_ACCEPT_IPV4_ONLY
};
struct dns_config {
    uint8_t *mem;
    uint32_t capacity;
    /* Supply Unix seconds before each query: the reference SOA serial uses time. */
    uint32_t now;
    /* The snapshot, every member from used to the end, which dns_config_same compares along
     * with the used bytes of mem. */
    uint32_t used;
    struct dns_host_ref hosts;
    struct dns_route_ref routes;
    struct dns_resolver_ref defaults;
    struct dns_search_ref search;
    /* The OS resolver host is self, or the first named peer when self is absent. */
    struct dns_host_ref resolvconf_host;
    struct dns_text_ref suffix;
    uint8_t accept_dns; /* enum dns_accept */
    uint8_t magic, exit_node, exit_dns_unavailable;
};
typedef void (*dns_reply_cb)(void *ctx, const uint8_t *reply, size_t len);
struct dns_forward {
    const char *route;
    struct dns_resolver_ref resolvers;
};
struct resolve_result;
/* Append cached node addresses, including short peer names, independently of
 * accept-dns. Extra records use upstream DNS, as tsdial's node-only cache does.
 * Returns 1 if found, 0 for upstream DNS. */
int dns_lookup(const struct dns_config *c, const char *name, struct resolve_result *result);
enum {
    DNS_FORWARD = 0,
    DNS_INVALID = -1,
    DNS_OVERFLOW = -2
};
/* dns_<kind>_at, one per object kind: the borrowed object r refers to, or NULL for none. Call
 * them through dns_at. */
#define DNS_OBJECT_AT(kind) \
    static inline const struct dns_##kind *dns_##kind##_at(const struct dns_config *c, \
                                                           struct dns_##kind##_ref r) \
    { \
        const void *at = r.off ? c->mem + r.off : NULL; \
        return at; \
    }
DNS_ARENA_KINDS(DNS_OBJECT_AT)
#undef DNS_OBJECT_AT
#define DNS_OBJECT_AT_CASE(kind) , struct dns_##kind##_ref : dns_##kind##_at
/* The borrowed object ref refers to, of the kind ref's type names: dns_at(c, h->addresses) is
 * a const struct dns_address *. NULL when ref is none. */
#define dns_at(c, ref) _Generic((ref)DNS_ARENA_KINDS(DNS_OBJECT_AT_CASE))((c), (ref))
/* The borrowed string r refers to, or "" for none: offset 0, where no object starts, holds
 * an empty string in every arena dns_config_init made. */
static inline const char *dns_str(const struct dns_config *c, struct dns_text_ref r)
{
    return (const char *)c->mem + r.off;
}
/* Whether b holds the same snapshot as a, wherever each arena is. now is not part of it. */
int dns_config_same(const struct dns_config *a, const struct dns_config *b);
/* Initialize a usable empty arena. Returns 0, or DNS_OVERFLOW after clearing c. */
int dns_config_init(struct dns_config *c, void *mem, size_t len);
/* Build an independent snapshot in mem, with at most len bytes including alignment.
 * accept is the accept-dns preference (the reference's CorpDNS), DNS_ACCEPT_ON or
 * DNS_ACCEPT_OFF: ON enables split DNS routes and default resolvers, and c->accept_dns
 * records it for OS DNS takeover, as DNS_ACCEPT_IPV4_ONLY when the self node asks.
 * Returns 0, or DNS_OVERFLOW. Failure clears c so it cannot serve a partial config.
 * Typical dual-stack hosts cost sizeof(dns_host)+2*sizeof(dns_address)+name bytes,
 * rounded to four bytes. IPv6-only queriers get the reference's IPv6-only answers. */
int dns_config_from_netmap(struct dns_config *c, const struct netmap *m, enum dns_accept accept,
                           void *mem, size_t len);
/* Make list (netmap resolvers, such as FallbackResolvers or an exit node's
 * ExitNodeDNSResolvers) the default resolvers of c, built by the function
 * above in the same arena. Returns 0, or DNS_OVERFLOW after clearing c. */
int dns_config_set_defaults(struct dns_config *c, const struct netmap *m,
                            struct nm_resolver_list list);
/* Append a literal URL/IP as the defaults. Returns 0 or DNS_OVERFLOW after clearing c. */
int dns_config_set_resolver(struct dns_config *c, const char *address);
enum {
    DNS_EXIT_DOH_URL_MAX = 96
};
/* Returns the first peer with id, or NULL. */
const struct nm_node *dns_exit_peer(const struct netmap *m, const char *id);
/* Returns 1 and writes the DNS URL if the peer advertises a usable PeerAPI address, else 0. */
int dns_exit_doh_url(const struct netmap *m, const struct nm_node *peer,
                     char url[DNS_EXIT_DOH_URL_MAX]);
/* Select and filter exit-node resolvers. Returns 0 or DNS_OVERFLOW after clearing c. */
int dns_config_exit(struct dns_config *c, const struct netmap *m, const char *id);
/* Returns response length, DNS_FORWARD with fwd populated, or a negative error.
 * q and out must not overlap. cap bounds every write. DNS_INVALID means malformed
 * input that cannot be answered safely; DNS_OVERFLOW means retry with more space.
 * UDP TC follows the reference: retain the whole response and set TC if too large.
 * Forwarding names and resolvers borrow c; no I/O, allocation, or mutation of q. */
int dns_query(const struct dns_config *c, const uint8_t *q, size_t n, uint8_t *out, size_t cap,
              struct dns_forward *fwd);
#endif
