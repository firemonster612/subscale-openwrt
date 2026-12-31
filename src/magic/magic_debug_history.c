/* Retain compressed endpoint history with the reference's per-peer event quota. */
#define _GNU_SOURCE
#include "base/bitset.h"
#include "base/fmt.h"
#include "base/key.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "magic/magic_debug.h"
#include "magic/magic_internal.h"
#include "magic/magic_path.h"
#include "netmap/netmap.h"
#include "netmap/netmap_key.h"
#include "proto/json_write.h"
#include "tailcfg/tailcfg.h"
#include <stdint.h>
#include <string.h>
#include <time.h>

enum {
    HISTORY_EVENTS = 8192,
    HISTORY_VALUES = 262144,
    HISTORY_NONE = UINT16_MAX,
    HISTORY_KEY_SLOTS = 2 * NETMAP_MAX_PEERS
};
struct history_event {
    uint64_t when, values;
    uint16_t record, next, bytes, from, to;
    uint8_t kind;
};
/* Every netmap peer the history has seen, and the disco key it was last seen with. A peer
 * gets a record at its first event; until then it had no home DERP and no endpoints, so
 * the disco key is all a change is measured against. */
struct history_seen {
    struct node_public key;
    struct disco_public disco;
    uint16_t record; /* one-based index into records, 0 before the first event */
    uint8_t used;
};
/* A peer's events, and the home DERP and endpoints the netmap last gave it. A free
 * record's head links the free list. */
struct history_record {
    uint16_t head, tail, count, home;
    uint8_t nendpoints, failed;
    struct netaddr endpoints[TAILCFG_MAX_ENDPOINTS];
};
static struct {
    struct history_seen seen[NETMAP_MAX_PEERS];
    /* The used seen entries by key: open addressing, one-based seen indexes. */
    uint16_t by_key[HISTORY_KEY_SLOTS];
    struct history_record records[NETMAP_MAX_PEERS];
    struct history_event events[HISTORY_EVENTS];
    char values[HISTORY_VALUES];
    uint64_t value_position;
    uint16_t allocated, free, records_allocated, records_free, limit;
    uint8_t initialized;
} debug_history;
static const char *const event_names[] = {"updateFromNode-DERP",
                                          "updateFromNode-disco-key-changed",
                                          "updateFromNode-new-Endpoints",
                                          "deleteEndpointLocked-updateFromNode",
                                          "handlePongConnLocked-bestAddr-update",
                                          "handlePongConnLocked-bestAddr-latency",
                                          "handleCallMeMaybe-new-endpoints",
                                          "stopAndReset-resetLocked",
                                          "deleteEndpointLocked-sendPingsLocked",
                                          "deleteEndpointLocked-addCandidateEndpoint",
                                          "deleteEndpointLocked-handleCallMeMaybe"};

static int deletion(unsigned kind)
{
    return kind == MAGIC_DEBUG_DELETE || kind >= MAGIC_DEBUG_DELETE_SEND;
}

static uint16_t *key_slot(const struct node_public *key)
{
    uint64_t h;
    memcpy(&h, key->b, sizeof h);
    size_t i = (size_t)(h % HISTORY_KEY_SLOTS);
    while (debug_history.by_key[i] &&
           !key_node_equal(&debug_history.seen[debug_history.by_key[i] - 1].key, key))
        i = i + 1 < HISTORY_KEY_SLOTS ? i + 1 : 0;
    return &debug_history.by_key[i];
}

static struct history_seen *find(const struct node_public *key)
{
    uint16_t i = *key_slot(key);
    return i ? &debug_history.seen[i - 1] : NULL;
}

static void index_keys(void)
{
    memset(debug_history.by_key, 0, sizeof debug_history.by_key);
    for (unsigned i = 0; i < NETMAP_MAX_PEERS; i++)
        if (debug_history.seen[i].used)
            *key_slot(&debug_history.seen[i].key) = (uint16_t)(i + 1);
}

/* The peer's record, taken from the free list or the untouched tail at its first event. */
static struct history_record *record_of(struct history_seen *s)
{
    if (!s->record) {
        uint16_t index = debug_history.records_free;
        if (index)
            debug_history.records_free = debug_history.records[index - 1].head;
        else
            index = ++debug_history.records_allocated; /* at most one per seen peer */
        struct history_record *r = &debug_history.records[index - 1];
        r->head = r->tail = HISTORY_NONE;
        r->count = r->home = 0;
        r->nendpoints = r->failed = 0;
        s->record = index;
    }
    return &debug_history.records[s->record - 1];
}

static void release(struct history_seen *s)
{
    if (s->record) {
        struct history_record *r = &debug_history.records[s->record - 1];
        while (r->head != HISTORY_NONE) {
            uint16_t index = r->head;
            struct history_event *e = &debug_history.events[index];
            r->head = e->next;
            e->next = debug_history.free;
            debug_history.free = index;
        }
        r->head = debug_history.records_free;
        debug_history.records_free = s->record;
    }
    s->record = 0;
    s->used = 0;
}

static struct history_event *record(struct history_record *r, unsigned kind)
{
    uint16_t index;
    if (r->count >= debug_history.limit) {
        index = r->head;
        r->head = debug_history.events[index].next;
        r->count--;
    } else if (debug_history.free != HISTORY_NONE) {
        index = debug_history.free;
        debug_history.free = debug_history.events[index].next;
    } else if (debug_history.allocated < HISTORY_EVENTS)
        index = debug_history.allocated++;
    else {
        r->failed = 1;
        return NULL;
    }
    struct history_event *e = &debug_history.events[index];
    *e = (struct history_event){.next = HISTORY_NONE,
                                .kind = (uint8_t)kind,
                                .record = (uint16_t)(r - debug_history.records),
                                .values = debug_history.value_position};
    struct timespec now = loop_wall_clock();
    e->when = (uint64_t)now.tv_sec * UINT64_C(1000000000) + (uint64_t)now.tv_nsec;
    if (r->count)
        debug_history.events[r->tail].next = index;
    else
        r->head = index;
    r->tail = index;
    r->count++;
    return e;
}

static void append_value(void *ctx, const char *s, size_t n)
{
    struct history_event *e = ctx;
    if (n > (size_t)UINT16_MAX - e->bytes) {
        debug_history.records[e->record].failed = 1;
        return;
    }
    for (size_t i = 0; i < n; i++)
        debug_history.values[debug_history.value_position++ % HISTORY_VALUES] = s[i];
    e->bytes = (uint16_t)(e->bytes + n);
}

static void event(struct history_record *r, unsigned kind, const struct netaddr *addresses,
                  size_t count)
{
    struct history_event *e = record(r, kind);
    if (!e || !addresses)
        return;
    struct json_w w;
    json_w_init(&w, NULL, 0);
    w.write = append_value;
    w.ctx = e;
    if (!deletion(kind))
        json_arr(&w);
    for (size_t i = 0; i < count; i++) {
        char text[NETADDR_PORT_TEXT_MAX];
        netaddr_format_port(&addresses[i], text, sizeof text);
        json_str(&w, text, strlen(text));
    }
    if (!deletion(kind))
        json_arr_end(&w);
}

void magic_debug_history_event(const struct node_public *node, unsigned kind,
                               const struct netaddr *addresses, size_t count)
{
    struct history_seen *s = find(node);
    if (s)
        event(record_of(s), kind, addresses, count);
}

static int contains(const struct netaddr *addresses, size_t count, const struct netaddr *a)
{
    for (size_t i = 0; i < count; i++)
        if (netaddr_equal(&addresses[i], a))
            return 1;
    return 0;
}

/* Endpoints the netmap added and removed since the peer was last seen. A peer without a
 * record had none, so one with none still needs no record. */
static void update_endpoints(struct history_seen *s, const struct netmap *m,
                             const struct nm_node *n)
{
    if (!s->record && !n->endpoints.first.off)
        return;
    struct history_record *r = record_of(s);
    struct netaddr addresses[TAILCFG_MAX_ENDPOINTS], added[TAILCFG_MAX_ENDPOINTS];
    size_t count = 0, nadded = 0;
    for (const struct nm_endpoint *ep = netmap_first(m, n->endpoints); ep;
         ep = netmap_next(m, ep)) {
        if (count == TAILCFG_MAX_ENDPOINTS) {
            r->failed = 1;
            return;
        }
        struct netaddr *a = &addresses[count++];
        *a = netmap_endpoint_addr(ep);
        if (!contains(r->endpoints, r->nendpoints, a))
            added[nadded++] = *a;
    }
    if (nadded)
        event(r, MAGIC_DEBUG_ENDPOINTS, added, nadded);
    for (size_t i = 0; i < r->nendpoints; i++)
        if (!contains(addresses, count, &r->endpoints[i]))
            event(r, MAGIC_DEBUG_DELETE, &r->endpoints[i], 1);
    memcpy(r->endpoints, addresses, count * sizeof addresses[0]);
    r->nendpoints = (uint8_t)count;
}

static void update_peer(struct history_seen *s, const struct netmap *m, const struct nm_node *n)
{
    if (!key_disco_equal(&s->disco, netmap_node_disco_key(n))) {
        (void)record(record_of(s), MAGIC_DEBUG_DISCO);
        s->disco = *netmap_node_disco_key(n);
    }
    uint16_t home = s->record ? debug_history.records[s->record - 1].home : 0;
    if (home != n->home_derp) {
        struct history_record *r = record_of(s);
        struct history_event *e = record(r, MAGIC_DEBUG_DERP);
        if (e) {
            e->from = home;
            e->to = (uint16_t)n->home_derp;
        }
        r->home = (uint16_t)n->home_derp;
    }
    update_endpoints(s, m, n);
}

void magic_debug_history_update(void)
{
    const struct netmap *m = magic_netmap();
    if (!m)
        return;
    if (!debug_history.initialized) {
        debug_history.initialized = 1;
        debug_history.free = HISTORY_NONE;
    }
    size_t count = 0;
    for (const struct nm_node *n = netmap_first(m, netmap_state(m)->peers); n;
         n = netmap_next(m, n))
        count++;
    debug_history.limit = (uint16_t)(count ? HISTORY_EVENTS / count : 2);
    if (debug_history.limit < 2)
        debug_history.limit = 2;
    /* Forget the peers that left before taking new ones, which may need their slots. */
    static uint8_t kept[BITSET_BYTES(NETMAP_MAX_PEERS)];
    memset(kept, 0, sizeof kept);
    const struct nm_node *peers = netmap_first(m, netmap_state(m)->peers);
    for (const struct nm_node *n = peers; n; n = netmap_next(m, n)) {
        const struct history_seen *s = find(netmap_node_key(n));
        if (s)
            bitset_set(kept, (size_t)(s - debug_history.seen));
    }
    for (unsigned i = 0; i < NETMAP_MAX_PEERS; i++)
        if (debug_history.seen[i].used && !bitset_test(kept, i))
            release(&debug_history.seen[i]);
    index_keys();
    unsigned next_free = 0;
    for (const struct nm_node *n = peers; n; n = netmap_next(m, n)) {
        struct history_seen *s = find(netmap_node_key(n));
        while (!s && next_free < NETMAP_MAX_PEERS && debug_history.seen[next_free].used)
            next_free++;
        if (!s && next_free < NETMAP_MAX_PEERS) {
            s = &debug_history.seen[next_free];
            *s = (struct history_seen){.used = 1};
            s->key = *netmap_node_key(n);
            s->disco = *netmap_node_disco_key(n);
            *key_slot(&s->key) = (uint16_t)(++next_free);
        }
        if (!s)
            break;
        update_peer(s, m, n);
    }
}

void magic_debug_history_peer(const struct nm_node *n)
{
    const struct netmap *m = magic_netmap();
    struct history_seen *s = m ? find(netmap_node_key(n)) : NULL;
    if (s)
        update_peer(s, m, n);
}

void magic_debug_history_reset(void)
{
    for (unsigned i = 0; i < NETMAP_MAX_PEERS; i++)
        if (debug_history.seen[i].used)
            (void)record(record_of(&debug_history.seen[i]), MAGIC_DEBUG_RESET);
}

void magic_debug_history_clear(void)
{
    if (!debug_history.initialized)
        return;
    for (unsigned i = 0; i < NETMAP_MAX_PEERS; i++)
        if (debug_history.seen[i].used)
            release(&debug_history.seen[i]);
    index_keys();
}

static void derp_address(struct json_w *w, const char *name, unsigned region)
{
    char addr[NETADDR_PORT_TEXT_MAX];
    if (region) {
        struct netaddr a = magic_derp_addr((uint16_t)region);
        netaddr_format_port(&a, addr, sizeof addr);
    } else
        fmt_copy(addr, sizeof addr, "");
    json_key_str(w, name, addr);
}

const char *magic_debug_peer_changes(struct json_w *w, const struct node_public *peer)
{
    if (!magic_identity()->have_key)
        return "tailscaled stopped";
    struct history_seen *s = find(peer);
    if (!s)
        return "unknown peer";
    static const struct history_record none = {.head = HISTORY_NONE};
    const struct history_record *p = s->record ? &debug_history.records[s->record - 1] : &none;
    if (p->failed)
        return "endpoint history storage limit exceeded";
    for (uint16_t i = p->head; i != HISTORY_NONE; i = debug_history.events[i].next) {
        const struct history_event *e = &debug_history.events[i];
        if (e->bytes && debug_history.value_position - e->values > HISTORY_VALUES)
            return "endpoint history storage limit exceeded";
    }
    json_arr(w);
    for (uint16_t i = p->head; i != HISTORY_NONE; i = debug_history.events[i].next) {
        const struct history_event *e = &debug_history.events[i];
        char when[64];
        fmt_time(when, sizeof when, (int64_t)(e->when / UINT64_C(1000000000)),
                 (uint32_t)(e->when % UINT64_C(1000000000)), 0);
        json_obj(w);
        json_key_str(w, "When", when);
        char what[96];
        const char *name = event_names[e->kind];
        if (deletion(e->kind) && !e->bytes) {
            fmt(what, sizeof what, "deleteEndpointLocked-bestAddr-%s",
                name + strlen("deleteEndpointLocked-"));
            name = what;
        }
        json_key_str(w, "What",
                     e->kind == MAGIC_DEBUG_DERP && !e->to ? "updateFromNode-remove-DERP" : name);
        if (e->kind == MAGIC_DEBUG_DERP) {
            derp_address(w, "From", e->from);
            if (e->to)
                derp_address(w, "To", e->to);
        } else if (e->kind == MAGIC_DEBUG_PONG_UPDATE || e->kind == MAGIC_DEBUG_PONG_LATENCY) {
            json_key(w, "From");
            json_obj(w);
            json_obj_end(w);
            json_key(w, "To");
            json_obj(w);
            json_obj_end(w);
        } else if (deletion(e->kind) && !e->bytes) {
            json_key(w, "From");
            json_obj(w);
            json_obj_end(w);
        } else if (e->bytes) {
            char value[TAILCFG_MAX_ENDPOINTS * 60 + 4];
            if (e->bytes > sizeof value)
                return "endpoint history storage limit exceeded";
            for (unsigned k = 0; k < e->bytes; k++)
                value[k] = debug_history.values[(e->values + k) % HISTORY_VALUES];
            json_key(w, deletion(e->kind) ? "From" : "To");
            json_raw(w, value, e->bytes);
        }
        json_obj_end(w);
    }
    json_arr_end(w);
    return NULL;
}
