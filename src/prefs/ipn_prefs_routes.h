/* Build a sorted advertised route list from caller-decoded prefixes. */
#ifndef SUBSCALE_IPN_PREFS_ROUTES_H
#define SUBSCALE_IPN_PREFS_ROUTES_H
#include <stddef.h>

struct ipn_prefs;
struct netprefix;

struct ipn_route_list {
    struct netprefix *items;
    size_t count;
};

enum ipn_route_error {
    IPN_ROUTE_OK,
    IPN_ROUTE_INVALID,
    IPN_ROUTE_HOST_BITS,
    IPN_ROUTE_VIA_BITS,
    IPN_ROUTE_VIA_SITE,
    IPN_ROUTE_FULL,
    IPN_ROUTE_MISSING_V4,
    IPN_ROUTE_MISSING_V6,
};

/* items has room for IPN_MAX_ROUTES. Insertion is sorted and skips duplicates. */
enum ipn_route_error ipn_prefs_routes_insert(struct ipn_route_list *list,
                                             const struct netprefix *p);
/* Fill p and insert it after checking the CIDR and host bits. */
enum ipn_route_error ipn_prefs_routes_parse(struct ipn_route_list *list, struct netprefix *p,
                                            const char *text);
/* Check via prefix lengths and site IDs. Other prefixes pass through. */
enum ipn_route_error ipn_prefs_routes_check_via(const struct netprefix *p);
/* Explicit default routes must be paired even when advertise_exit is set. */
enum ipn_route_error ipn_prefs_routes_write(const struct ipn_route_list *list,
                                            struct ipn_prefs *prefs, int advertise_exit);
#endif
