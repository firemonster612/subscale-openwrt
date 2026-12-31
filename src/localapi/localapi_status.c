/* ipnstate.Status for LocalAPI's status endpoint, written in pieces so that
 * its size is bounded by the tailnet, not a buffer; the values come from
 * localapi_status_values.c. */
#include "base/flag.h"
#include "base/fmt.h"
#include "base/key.h"
#include "ipn/ipn.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "netmap/netmap.h"
#include "netmap/netmap_json.h"
#include "netmap/netmap_key.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>

/* Go marshals map keys in sorted text order; select the next key each pass
 * instead of sorting, as status is rare and peer counts are bounded. */
static const uint8_t *next_peer(const struct netmap *m, const uint8_t *after,
                                const struct nm_node **node)
{
    *node = NULL;
    if (!m) {
        const struct node_public *key =
            ipn_status_next_retained_peer(KEY_AT(struct node_public, after));
        return key ? key->b : NULL;
    }
    const struct nm_node *best = NULL;
    for (const struct nm_node *p = netmap_first(m, netmap_state(m)->peers); p;
         p = netmap_next(m, p))
        if ((!after || memcmp(netmap_node_key(p)->b, after, 32) > 0) &&
            (!best || memcmp(netmap_node_key(p)->b, netmap_node_key(best)->b, 32) < 0))
            best = p;
    *node = best;
    return best ? netmap_node_key(best)->b : NULL;
}

/* The user after the one with id after (if has_after), in Go's key order.
 * only, if nonzero, restricts to one user: without peers, status lists just self's. */
static const struct nm_user *next_user(const struct netmap *m, int has_after, int64_t after,
                                       int64_t only)
{
    const struct nm_user *best = NULL;
    for (const struct nm_user *u = netmap_first(m, netmap_state(m)->users); u;
         u = netmap_next(m, u))
        if ((!only || u->id == only) && (!has_after || netmap_json_user_cmp(after, u->id) < 0) &&
            (!best || netmap_json_user_cmp(u->id, best->id) < 0))
            best = u;
    return best;
}

/* Tab-indented text being appended to a caller's buffer; overflow is sticky. */
struct piece {
    char *buf;
    size_t len, cap;
    int overflow;
};

static void put(struct piece *p, const char *s)
{
    size_t n = strlen(s);
    if (p->overflow || n > p->cap - p->len) {
        p->overflow = 1;
        return;
    }
    memcpy(p->buf + p->len, s, n);
    p->len += n;
}

/* Appends the compact JSON value in w as json.Indent would write it nested
 * depth levels deep: indented on its own, then depth more tabs after each
 * newline (JSON strings hold no raw newlines). */
static void put_value(struct piece *p, const struct json_w *w, unsigned depth)
{
    char *v = p->buf + p->len;
    size_t room = p->cap - p->len, n = (size_t)-1, lines = 0;
    if (!p->overflow && !w->overflow)
        n = json_indent(v, room, w->buf, w->len, "\t");
    if (n != (size_t)-1)
        for (size_t i = 0; i < n; i++)
            lines += v[i] == '\n';
    if (n == (size_t)-1 || lines * depth > room - n) {
        p->overflow = 1;
        return;
    }
    size_t j = n + lines * depth;
    p->len += j;
    for (size_t i = n; i--;) { /* back to front: j never falls behind i */
        if (v[i] == '\n') {
            j -= depth;
            memset(v + j, '\t', depth);
        }
        v[--j] = v[i];
    }
}

enum {
    HEAD,
    PEER_MAP,
    PEERS,
    USER_MAP,
    USERS,
    CLIENT_VERSION,
    DONE
};
/* Status in progress: in a /status request's state, or on the stack of localapi_status_write. */
struct status_progress {
    uint8_t phase, peers;
    uint32_t count; /* entries of the current map written */
    uint8_t peer[32];
    int64_t user;
};
LOCALAPI_STATE(status_progress_of, struct status_progress);

/* What status_next found after the head, in Status's order. */
enum status_part {
    STATUS_MAP_OPEN, /* key's map has entries */
    STATUS_MAP_NULL, /* key's map is null */
    STATUS_ENTRY,    /* key and its value, in the open map */
    STATUS_MAP_END,
    STATUS_MEMBER, /* key and its value, the last member */
    STATUS_END
};

/* The walk of Status after its head that both writers share: advances s past the next part,
 * names it in key and writes its value, compact, into w. */
static enum status_part status_next(struct status_progress *s, struct json_w *w, char key[73])
{
    const struct netmap *m = ipn_netmap();
    const struct nm_node *self = m ? netmap_self(m) : NULL;
    int64_t only = !s->peers && self ? self->user : 0;
    switch (s->phase) {
    case PEER_MAP: {
        const struct nm_node *node;
        int any = s->peers && next_peer(m, NULL, &node);
        fmt_copy(key, 73, "Peer");
        s->phase = any ? PEERS : USER_MAP;
        return any ? STATUS_MAP_OPEN : STATUS_MAP_NULL;
    }
    case PEERS: {
        const struct nm_node *n;
        const uint8_t *peer = next_peer(m, s->count ? s->peer : NULL, &n);
        if (!peer) {
            s->phase = USER_MAP;
            return STATUS_MAP_END;
        }
        fmt_key(key, "nodekey:", peer);
        localapi_status_peer(w, m, n, 0, peer);
        memcpy(s->peer, peer, 32);
        s->count++;
        return STATUS_ENTRY;
    }
    case USER_MAP: {
        int any = m && (s->peers || self) && next_user(m, 0, 0, only);
        fmt_copy(key, 73, "User");
        s->phase = any ? USERS : CLIENT_VERSION;
        s->count = 0;
        return any ? STATUS_MAP_OPEN : STATUS_MAP_NULL;
    }
    case USERS: {
        const struct nm_user *u = m ? next_user(m, s->count != 0, s->user, only) : NULL;
        if (!u) {
            s->phase = CLIENT_VERSION;
            return STATUS_MAP_END;
        }
        fmt(key, 73, "%lld", (long long)u->id);
        netmap_json_user(w, m, u);
        s->user = u->id;
        s->count++;
        return STATUS_ENTRY;
    }
    case CLIENT_VERSION:
        /* v1.104.7 publishes a ClientVersion value, but ipnlocal subscribes to a pointer. */
        fmt_copy(key, 73, "ClientVersion");
        json_null(w);
        s->phase = DONE;
        return STATUS_MEMBER;
    default:
        return STATUS_END;
    }
}

/* Writes the next piece of the status as json.Encoder writes it with a tab indent: the members
 * before Peer with Peer's opening, then one piece per map entry, map end, User's opening and
 * ClientVersion. The compact JSON is built in the reply scratch. Nothing advances when a piece
 * does not fit. */
static size_t status_piece(struct localapi_req *r, char *out, size_t cap)
{
    struct status_progress *s = status_progress_of(r);
    struct status_progress next = *s;
    struct piece p = {out, 0, cap, 0};
    struct json_w w;
    char key[73];
    localapi_json_init(&w);
    if (s->phase == HEAD) {
        localapi_status_head(&w);
        put_value(&p, &w, 0);
        if (!p.overflow)
            p.len -= 2; /* reopen the object: drop its closing "\n}" */
        next.phase = PEER_MAP;
        localapi_json_init(&w);
    }
    enum status_part part = status_next(&next, &w, key);
    switch (part) {
    case STATUS_MAP_OPEN:
    case STATUS_MAP_NULL:
        put(&p, ",\n\t\"");
        put(&p, key);
        put(&p, part == STATUS_MAP_OPEN ? "\": {" : "\": null");
        break;
    case STATUS_ENTRY:
        put(&p, next.count > 1 ? ",\n\t\t\"" : "\n\t\t\"");
        put(&p, key);
        put(&p, "\": ");
        put_value(&p, &w, 2);
        break;
    case STATUS_MAP_END:
        put(&p, "\n\t}");
        break;
    case STATUS_MEMBER:
        put(&p, ",\n\t\"");
        put(&p, key);
        put(&p, "\": ");
        put_value(&p, &w, 1);
        put(&p, "\n}\n");
        break;
    case STATUS_END:
        return LOCALAPI_STREAM_END;
    }
    if (p.overflow)
        return LOCALAPI_STREAM_FULL;
    *s = next;
    return p.len;
}

void localapi_serve_status(struct localapi_req *r)
{
    if (!localapi_reserve_large_reply(r))
        return;
    char v[LOCALAPI_QUERY_MAX];
    int peers = 1; /* def.Bool: an absent or unparsable value means true. */
    if (localapi_form_value(r, "peers", v, sizeof v))
        flag_parse_bool(v, &peers);
    struct status_progress *s = status_progress_of(r);
    s->peers = (uint8_t)peers;
    localapi_stream(r, status_piece);
}

void localapi_status_write(struct json_w *w, int peers)
{
    struct json_w value;
    localapi_json_init(&value);
    localapi_status_head(&value);
    if (value.overflow) {
        w->overflow = 1;
        return;
    }
    json_obj(w);
    size_t cursor = 0, len;
    const char *member;
    char key[73];
    while ((member = json_value_next(value.buf, value.len, &cursor, key, sizeof key, &len))) {
        json_key(w, key);
        json_raw(w, member, len);
    }
    struct status_progress s = {.phase = PEER_MAP, .peers = (uint8_t)peers};
    for (;;) {
        localapi_json_init(&value);
        enum status_part part = status_next(&s, &value, key);
        if (value.overflow)
            w->overflow = 1;
        if (part == STATUS_MAP_END || part == STATUS_END) {
            json_obj_end(w);
            if (part == STATUS_END)
                return;
            continue;
        }
        json_key(w, key);
        if (part == STATUS_MAP_OPEN)
            json_obj(w);
        else if (part == STATUS_MAP_NULL)
            json_null(w);
        else
            json_raw(w, value.buf, value.len);
    }
}
