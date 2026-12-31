/* Internal conn25 configuration and pool representation. */
#ifndef SUBSCALE_CONN25_INTERNAL_H
#define SUBSCALE_CONN25_INTERNAL_H
#include "base/netaddr.h"
#include "conn25/conn25.h"
#include <stddef.h>
#include <stdint.h>

enum {
    CONN25_APP_NAME = 64,
    CONN25_APP_MAX = 32,
    CONN25_DOMAIN_BYTES = 8192,
    CONN25_TAG_BYTES = 2048
};
enum conn25_pool_id {
    CONN25_V4_MAGIC,
    CONN25_V6_MAGIC,
    CONN25_V4_TRANSIT,
    CONN25_V6_TRANSIT,
    CONN25_POOL_COUNT
};
struct conn25_range {
    struct netaddr first, last;
};
struct conn25_pool {
    struct conn25_range ranges[CONN25_POOL_RANGES_MAX];
    uint64_t capacity;
    size_t count;
};
struct conn25_app {
    char name[CONN25_APP_NAME];
    uint16_t domains, domains_end, tags, tags_end;
    int self_connector;
};
struct conn25_config {
    struct conn25_app apps[CONN25_APP_MAX];
    struct conn25_pool pools[CONN25_POOL_COUNT];
    char domains[CONN25_DOMAIN_BYTES];
    char tags[CONN25_TAG_BYTES];
    size_t app_count, domains_used, tags_used;
};
struct nm_node;
struct netmap;
struct json_w;

/* Returns NULL until the first valid configuration with apps. */
const struct conn25_config *conn25_config(void);
const struct conn25_app *conn25_find_app(const char *name);
int conn25_granted(const struct netmap *map, const struct nm_node *peer,
                   const struct netaddr *source, const char *app);
int conn25_addr_compare(const struct netaddr *a, const struct netaddr *b);
int conn25_pool_parse(struct conn25_pool *pool, const char *list, size_t len);
int conn25_pool_contains(const struct conn25_pool *pool, const struct netaddr *addr);
struct netaddr conn25_pool_next(const struct conn25_pool *pool, const struct netaddr *last);
int conn25_pool_same(const struct conn25_pool *a, const struct conn25_pool *b);
void conn25_client_reconfig(const struct conn25_config *old, const struct conn25_config *cfg);
void conn25_client_reset(void);
void conn25_client_state(struct json_w *w);
const char *conn25_client_app(const char *name);
int conn25_reserve(const char *app, const char *domain, const struct netaddr *dst, uint32_t ttl,
                   struct netaddr *magic);
int conn25_select_connector(const char *name, struct netaddr *addr, struct node_public *key);
int conn25_send_assignment(const char *app, const struct netaddr *transit,
                           const struct netaddr *dst);
void conn25_send_reset(void);
void conn25_registration_done(const struct netaddr *transit, const struct netaddr *dst,
                              const char *app, const struct node_public *peer);
const struct netaddr *conn25_transit_for_magic(const struct netaddr *magic);
const struct netaddr *conn25_real_for_transit(const struct netaddr *source,
                                              const struct netaddr *transit);
void conn25_client_flow_open(const struct netaddr *transit);
void conn25_client_flow_close(const struct netaddr *transit);
void conn25_flows_reset(void);
void conn25_mappings_reset(void);
void conn25_connector_state(struct json_w *w);
#endif
