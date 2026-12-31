/* Policy, PeerAPI registrations and active state for conn25. */
#ifndef SUBSCALE_CONN25_H
#define SUBSCALE_CONN25_H
#include <stddef.h>
#include <stdint.h>

#define CONN25_DNS_SCHEME "tailscale-app:"
#define CONN25_TRANSIT_PATH "/v0/connector/transit-ip"
#define CONN25_MAPPING_MAX 24 /* address assignments per role */
#define CONN25_POOL_RANGES_MAX 16
/* A closed range of N-bit addresses needs at most 2(N-1) CIDRs. */
#define CONN25_MAGIC_ROUTES_MAX (CONN25_POOL_RANGES_MAX * 2 * (31 + 127))

enum {
    CONN25_BATCH_MAX = 32,
    CONN25_REPLY_MAX = CONN25_BATCH_MAX * 97 + 16,
    CONN25_DNS_URL_MAX = 288,
    CONN25_STATE_MAX = 72 * 1024 /* both roles' full state, including JSON escaping */
};

struct json_w;
struct netaddr;
struct netmap;
struct netprefix;
struct node_public;
struct packet;
struct conn25_app;
typedef int conn25_dns_route_fn(void *ctx, const char *suffix, const char *app);
typedef void conn25_route_fn(void *ctx, const struct netprefix *prefix);
typedef void conn25_transit_fn(const struct node_public *peer, const struct netaddr *transit);

enum conn25_packet_result {
    CONN25_PACKET_ACCEPT,
    CONN25_PACKET_UNMAPPED
};

#ifndef UTS_OMIT_CONN25
void conn25_reconfig(const struct netmap *map);
void conn25_reset(void);
void conn25_advertise(int advertise);
int conn25_dns_routes(const struct netmap *map, conn25_dns_route_fn *add, void *ctx);
/* Resolve a tailscale-app resolver to the current connector PeerAPI URL. */
int conn25_dns_url(const char *app, char out[CONN25_DNS_URL_MAX]);
/* Map a local DNS response. The returned bytes are borrowed until the next rewrite. */
const uint8_t *conn25_dns_rewrite(const uint8_t *wire, size_t *len);
int conn25_configured(void);
/* Install the OS routes separately from the WireGuard-only host routes. */
void conn25_magic_routes(conn25_route_fn *add, void *ctx);
void conn25_transit_routes(conn25_transit_fn *add);
void conn25_watch_transit_routes(void (*changed)(void));
int conn25_transit_destination(const struct netaddr *addr);
int conn25_allow_link_local(const struct netaddr *addr);
enum conn25_packet_result conn25_from_tun(struct packet *q, uint8_t *ip);
enum conn25_packet_result conn25_from_peer(struct packet *q, uint8_t *ip);
void conn25_resend(const struct node_public *peer, const struct netaddr *transit);
int conn25_source_allowed(const struct node_public *peer, const struct netaddr *source);
void conn25_state(struct json_w *w);
/* -1 for a request that could not be decoded. On success writes the batch's results. */
int conn25_register(struct json_w *w, const struct netmap *map, const struct netaddr *remote,
                    const char *body, size_t len);
/* Select the app named by the PeerAPI query, if its connector tag and grant match. */
const struct conn25_app *conn25_dns_app(const struct netmap *map, const struct netaddr *remote,
                                        const char *query);
int conn25_dns_name_allowed(const struct conn25_app *app, const char *name);
#else
static inline int conn25_configured(void)
{
    return 0;
}
static inline void conn25_magic_routes(conn25_route_fn *add, void *ctx)
{
    (void)add;
    (void)ctx;
}
static inline void conn25_transit_routes(conn25_transit_fn *add)
{
    (void)add;
}
static inline void conn25_watch_transit_routes(void (*changed)(void))
{
    (void)changed;
}
static inline int conn25_transit_destination(const struct netaddr *addr)
{
    (void)addr;
    return 0;
}
static inline int conn25_allow_link_local(const struct netaddr *addr)
{
    (void)addr;
    return 0;
}
static inline enum conn25_packet_result conn25_from_tun(struct packet *q, uint8_t *ip)
{
    (void)q;
    (void)ip;
    return CONN25_PACKET_ACCEPT;
}
static inline enum conn25_packet_result conn25_from_peer(struct packet *q, uint8_t *ip)
{
    (void)q;
    (void)ip;
    return CONN25_PACKET_ACCEPT;
}
static inline void conn25_resend(const struct node_public *peer, const struct netaddr *transit)
{
    (void)peer;
    (void)transit;
}
static inline int conn25_source_allowed(const struct node_public *peer,
                                        const struct netaddr *source)
{
    (void)peer;
    (void)source;
    return 1;
}
static inline void conn25_reconfig(const struct netmap *map)
{
    (void)map;
}
static inline void conn25_reset(void)
{
}
static inline void conn25_advertise(int advertise)
{
    (void)advertise;
}
static inline int conn25_dns_routes(const struct netmap *map, conn25_dns_route_fn *add, void *ctx)
{
    (void)map;
    (void)add;
    (void)ctx;
    return 0;
}
static inline int conn25_dns_url(const char *app, char out[CONN25_DNS_URL_MAX])
{
    (void)app;
    (void)out;
    return -1;
}
static inline const uint8_t *conn25_dns_rewrite(const uint8_t *wire, size_t *len)
{
    (void)len;
    return wire;
}
static inline const struct conn25_app *
conn25_dns_app(const struct netmap *map, const struct netaddr *remote, const char *query)
{
    (void)map;
    (void)remote;
    (void)query;
    return NULL;
}
static inline int conn25_dns_name_allowed(const struct conn25_app *app, const char *name)
{
    (void)app;
    (void)name;
    return 0;
}
#endif
#endif
