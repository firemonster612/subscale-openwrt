/* The engine's contribution to ipn.Notify, from its WireGuard sessions and active DERPs. */
#include "base/fmt.h"
#include "base/key.h"
#include "base/loop.h"
#include "engine/engine.h"
#include "engine/engine_internal.h"
#include "netmap/netmap.h"
#include "netmap/netmap_key.h"
#include "proto/json_write.h"
#include "wg/wg.h"
#include <stdint.h>
#include <string.h>
#include <time.h>

struct engine_peer_io engine_peer_io(const struct node_public *peer)
{
    struct wg_io_stats io;
    int held = wg_peer_io(wg_lookup(&engine_wg, peer), loop_now(), &io);
    return (struct engine_peer_io){io.rx, io.tx, io.handshake, held};
}

static struct engine_peer_io peer_io(const struct nm_node *n)
{
    return engine_peer_io(netmap_node_key(n));
}

static const struct nm_node *next_live(const struct netmap *m, const struct nm_node *after)
{
    const struct nm_node *best = NULL;
    for (const struct nm_node *p = netmap_first(m, netmap_state(m)->peers); p;
         p = netmap_next(m, p)) {
        const struct node_public *key = netmap_node_key(p);
        if ((!after || memcmp(key->b, netmap_node_key(after)->b, sizeof key->b) > 0) &&
            (!best || memcmp(key->b, netmap_node_key(best)->b, sizeof key->b) < 0) &&
            peer_io(p).handshake)
            best = p;
    }
    return best;
}

static void live_peer(struct json_w *w, const struct nm_node *p)
{
    struct engine_peer_io io = peer_io(p);
    char key[KEY_NODE_TEXT_MAX], stamp[40];
    key_node_text(key, netmap_node_key(p));
    struct timespec t = loop_wall_at(io.handshake);
    fmt_time_local(stamp, sizeof stamp, t.tv_sec, (uint32_t)t.tv_nsec);
    json_key(w, key);
    json_obj(w);
    json_key_str(w, "NodeKey", key);
    json_key_i64(w, "TxBytes", (int64_t)io.tx);
    json_key_i64(w, "RxBytes", (int64_t)io.rx);
    json_key_str(w, "LastHandshake", stamp);
    json_obj_end(w);
}

void engine_ipn_status(struct json_w *w)
{
    const struct netmap *m = engine_running_map();
    uint64_t rx = 0, tx = 0;
    unsigned live = 0;
    for (const struct nm_node *p = m ? netmap_first(m, netmap_state(m)->peers) : NULL; p;
         p = netmap_next(m, p)) {
        struct engine_peer_io io = peer_io(p);
        rx += io.rx;
        tx += io.tx;
        live += io.handshake != 0;
    }
    json_obj(w);
    json_key_i64(w, "RBytes", (int64_t)rx);
    json_key_i64(w, "WBytes", (int64_t)tx);
    json_key_u64(w, "NumLive", live);
    json_key_u64(w, "LiveDERPs", engine.live_derps);
    json_key(w, "LivePeers");
    json_obj(w);
    if (m)
        for (const struct nm_node *p = NULL; (p = next_live(m, p));)
            live_peer(w, p);
    json_obj_end(w);
    json_obj_end(w);
}
