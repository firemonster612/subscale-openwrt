/* The metadata writer shared by the tailcfg JSON serializers. */
#ifndef SUBSCALE_NETMAP_JSON_INTERNAL_H
#define SUBSCALE_NETMAP_JSON_INTERNAL_H
#include "netmap/netmap_json.h"
#include "netmap/netmap_metadata.h"

/* Add the node's kept member k, unless it is absent or null. */
void netmap_json_node_endpoints(struct json_w *w, const struct netmap *m,
                                const struct nm_node *node);
void netmap_json_metadata(struct json_w *w, const struct netmap *m, const struct nm_node *node,
                          enum nm_meta k);
#endif
