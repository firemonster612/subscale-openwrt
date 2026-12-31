/* IPN bus updates borrowed from the most recently committed network map response. */
#ifndef SUBSCALE_NETMAP_WATCH_H
#define SUBSCALE_NETMAP_WATCH_H
struct netmap;
struct json_w;

enum netmap_watch_event {
    NETMAP_WATCH_FULL = 1,
    NETMAP_WATCH_PEERS = 2,
    NETMAP_WATCH_USERS = 4
};
unsigned netmap_watch_events(const struct netmap *m);
void netmap_watch_write_peers(struct json_w *w, const struct netmap *m, int patches);
#ifndef UTS_OMIT_CACHENETMAP
struct nm_node;
typedef int netmap_cache_peer_fn(void *ctx, const struct netmap *m, const struct nm_node *peer);
int netmap_watch_cache_delta(const struct netmap *m, netmap_cache_peer_fn *update,
                             netmap_cache_peer_fn *remove, void *ctx);
#endif
struct nm_user;
const struct nm_user *netmap_watch_next_user(const struct netmap *m, const struct nm_user *after);
#endif
