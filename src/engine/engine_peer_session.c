/* Translate WireGuard's session transitions into stable-node-ID notifications. */
#include "base/feature.h"
#include "base/fmt.h"
#include "base/gotime.h"
#include "base/key.h"
#include "base/loop.h"
#include "engine/engine.h"
#include "engine/engine_internal.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "netmap/netmap_json.h"
#include "netmap/netmap_key.h"
#include "proto/json_write.h"
#include "wg/wg.h"
#include <stddef.h>
#include <stdint.h>
#include <time.h>

static const char *const state_names[] = {
    [WG_SESSION_NONE] = "none",
    [WG_SESSION_HANDSHAKING] = "handshake",
    [WG_SESSION_ESTABLISHED] = "established",
    [WG_SESSION_EXPIRED] = "expired",
};

static struct peer_session {
    struct gotime at;
    char id[64];
    enum wg_session_state state;
} engine_peer_session[WG_MAX_SESSIONS];
static int engine_session_snapshot_seen;

static void count_state(enum wg_session_state state, int delta)
{
    switch (state) {
    case WG_SESSION_NONE:
        break;
    case WG_SESSION_HANDSHAKING:
        metric_change(WG_STATE_HANDSHAKE, delta);
        break;
    case WG_SESSION_ESTABLISHED:
        metric_change(WG_STATE_ESTABLISHED, delta);
        break;
    case WG_SESSION_EXPIRED:
        metric_change(WG_STATE_EXPIRED, delta);
        break;
    }
}

void engine_wg_peer_session(void *ctx, const struct wg_session *session,
                            enum wg_session_state state)
{
    (void)ctx;
    if (!engine.cb || !engine.cb->peer_session)
        return;
    struct peer_session *entry = &engine_peer_session[session - engine_wg.sessions];
    if (!entry->id[0] && engine.nm) {
        for (const struct nm_node *p = netmap_first(engine.nm, netmap_state(engine.nm)->peers); p;
             p = netmap_next(engine.nm, p)) {
            if (!key_node_equal(netmap_node_key(p), &session->peer->public_key))
                continue;
            fmt_copy(entry->id, sizeof entry->id, netmap_string(engine.nm, p->stable_id));
            break;
        }
    }
    if (!entry->id[0])
        return;
    struct timespec now = loop_wall_clock();
    entry->at = (struct gotime){now.tv_sec + GO_UNIX_OFFSET, (uint32_t)now.tv_nsec, 0, 1};
    if (UTS_HAS_CLIENTMETRICS && entry->state != state) {
        count_state(entry->state, -1);
        count_state(state, 1);
    }
    entry->state = state;
    engine_session_snapshot_seen = 1;
    engine.cb->peer_session(entry->id, state_names[entry->state], &entry->at);
    if (state == WG_SESSION_NONE)
        entry->id[0] = 0;
}

void engine_write_peer_session(struct json_w *w, const char *id, const char *state,
                               const struct gotime *time)
{
    json_key(w, id);
    json_obj(w);
    json_key_str(w, "PeerWireGuardState", state);
    netmap_json_time(w, "PeerWireGuardStateAt", time);
    json_obj_end(w);
}

void engine_write_peer_sessions(struct json_w *w)
{
    if (!engine_session_snapshot_seen)
        return;
    json_key(w, "PeerState");
    json_obj(w);
    for (size_t i = 0; i < WG_MAX_SESSIONS; i++) {
        const struct peer_session *entry = &engine_peer_session[i];
        if (entry->id[0])
            engine_write_peer_session(w, entry->id, state_names[entry->state], &entry->at);
    }
    json_obj_end(w);
}
