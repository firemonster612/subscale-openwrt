/* Tailscale traffic steering scores and rendezvous tie-breaking. */
#ifndef SUBSCALE_NETMAP_TRAFFIC_H
#define SUBSCALE_NETMAP_TRAFFIC_H
#include <stdint.h>
struct netmap;
struct nm_node;
int64_t netmap_traffic_priority(const struct netmap *m, const struct nm_node *n);
uint64_t netmap_traffic_rank(int64_t self, int64_t node);
#endif
