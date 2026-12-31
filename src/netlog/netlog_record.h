/* One bounded audit window of connection counts and node metadata. */
#ifndef SUBSCALE_NETLOG_RECORD_H
#define SUBSCALE_NETLOG_RECORD_H

#include "base/netaddr.h"
#include <stddef.h>
#include <stdint.h>
#include <time.h>

struct json_w;
struct netmap;
struct nm_node;

enum {
    NETLOG_FLOWS = 256,
    NETLOG_NODES = 2 * NETLOG_FLOWS + 1,
    NETLOG_NODE_BYTES = 16 * 1024,
    NETLOG_FLOW_JSON_MAX = 240, /* MaxConnectionCountsJSONSize, including array separator */
    NETLOG_BODY_MAX = NETLOG_FLOWS * NETLOG_FLOW_JSON_MAX + NETLOG_NODE_BYTES + 512
};
enum netlog_traffic {
    NETLOG_VIRTUAL,
    NETLOG_SUBNET,
    NETLOG_EXIT,
    NETLOG_PHYSICAL,
    NETLOG_TRAFFIC_TYPES
};
enum netlog_redaction {
    NETLOG_REDACT_TUPLE = 1,
    NETLOG_REDACT_SRC = 2,
    NETLOG_REDACT_DST = 4
};
struct netlog_connection {
    struct netaddr src, dst;
    uint8_t proto;
    uint8_t traffic, redact;
};
struct netlog_flow {
    struct netlog_connection conn;
    uint64_t count[4]; /* tx packets, tx bytes, rx packets, rx bytes */
};
struct netlog_node {
    int64_t id;
    uint16_t id_offset, id_len, offset, len;
};
struct netlog_record {
    struct timespec start;
    size_t flows, nodes, used;
    uint16_t slots[2 * NETLOG_FLOWS];
    struct netlog_flow flow[NETLOG_FLOWS];
    struct netlog_node node[NETLOG_NODES];
    char metadata[NETLOG_NODE_BYTES];
};

void netlog_record_begin(struct netlog_record *r, struct timespec start);
int netlog_record_node(struct netlog_record *r, const struct netmap *map,
                       const struct nm_node *node);
/* The key is the original tuple, in separate virtual and physical namespaces. */
struct netlog_flow *netlog_record_lookup(struct netlog_record *r,
                                         const struct netlog_connection *conn);
/* Returns NULL if the flow and its node metadata cannot both fit in this window. */
struct netlog_flow *netlog_record_reserve(struct netlog_record *r,
                                          const struct netlog_connection *conn,
                                          const struct netmap *map, const struct nm_node *src,
                                          const struct nm_node *dst);
static inline void netlog_flow_count(struct netlog_flow *flow, unsigned packets, size_t bytes,
                                     int receive)
{
    unsigned offset = receive ? 2 : 0;
    flow->count[offset] += packets;
    flow->count[offset + 1] += bytes;
}
/* Redacts exit tuples in place. Begin a new window before counting again. */
void netlog_record_json(struct json_w *w, struct netlog_record *r, struct timespec end);
#endif
