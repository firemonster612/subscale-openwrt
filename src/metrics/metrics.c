/* The fixed counters and the bounded registry of uploaded client metrics, exported as
 * Prometheus text: the client metrics and the user metrics. */
#include "metrics/metrics.h"
#include "base/ascii.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/netaddr.h"
#include "metrics/metrics_internal.h"
#include "metrics/metrics_serve.h"
#include "metrics/metrics_testing.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include "proto/packet.h"
#include "tailcfg/tailcfg.h"
#include <stdint.h>
#include <string.h>

/* Every count this module keeps: the fixed counters and the uploaded client metrics. */
static struct metrics_registry {
    uint64_t values[METRIC_END];
    struct uploaded_metric {
        char name[METRICS_NAME_MAX];
        uint64_t value;
        uint8_t gauge;
    } uploads[METRICS_UPLOAD_MAX];
    uint64_t probes[TAILCFG_MTU_PROBE_COUNT];
    struct metric_sample {
        int64_t key;
        uint64_t value;
    } samples[METRICS_FIXED_CLIENT_COUNT - METRICS_CUSTOM_MTU_START];
    size_t nuploads;
    uint8_t appc_seen, tun_seen, udp_rxq_seen;
} registry;
void metrics_test_reset(void)
{
    memset(&registry, 0, sizeof registry);
}
void metrics_add(enum metric_id id, uint64_t n)
{
    registry.values[id] += n;
}
void metrics_set(enum metric_id id, uint64_t n)
{
    registry.values[id] = n;
}
static void count_sample(size_t first, size_t end, int64_t key)
{
    for (size_t i = first; i < end; i++) {
        struct metric_sample *sample = &registry.samples[i - METRICS_CUSTOM_MTU_START];
        if (!sample->value || sample->key == key) {
            sample->key = key;
            sample->value++;
            return;
        }
    }
}
void metrics_disco_mtu(uint32_t mtu)
{
    if (mtu > registry.values[METRIC_DISCO_MAX_MTU])
        metrics_set(METRIC_DISCO_MAX_MTU, mtu);
    for (size_t i = 0; i < TAILCFG_MTU_PROBE_COUNT; i++) {
        if (tailcfg_wire_mtu_probes[i] == mtu) {
            registry.probes[i]++;
            return;
        }
    }
    count_sample(METRICS_CUSTOM_MTU_START, METRICS_UPNP_START, mtu);
}
void metrics_tun_txq_drops(uint64_t delta)
{
    registry.tun_seen = 1;
    metrics_add(METRIC_TUN_TXQ_DROPS, delta);
}
void metrics_udp_rxq_enabled(void)
{
    registry.udp_rxq_seen = 1;
}
void metrics_appc_sample(uint64_t writes, size_t routes)
{
    static const uint16_t bounds[] = {1, 2, 3, 4, 5, 10, 100, 1000, 10000};
    unsigned rate_bucket = 0, route_bucket = 0;
    while (rate_bucket < METRIC_APPC_RATE_OVER - METRIC_APPC_RATE_1 && writes > bounds[rate_bucket])
        rate_bucket++;
    while (route_bucket < METRIC_APPC_ROUTES_OVER - METRIC_APPC_ROUTES_1 &&
           routes > bounds[route_bucket])
        route_bucket++;
    registry.appc_seen = 1;
    metrics_add(METRIC_APPC_RATE_1 + rate_bucket, 1);
    metrics_add(METRIC_APPC_ROUTES_1 + route_bucket, 1);
}
#ifndef UTS_OMIT_PORTMAPPER
void metrics_upnp_fault(int64_t code)
{
    /* Unlike Go's unbounded map, keep the first 16 codes for the process lifetime.
     * A later distinct code has no series. Already registered codes still count. */
    count_sample(METRICS_UPNP_START, METRICS_FIXED_CLIENT_COUNT, code);
}
#endif
void metrics_count_rx(enum metric_path path, uint64_t n)
{
    registry.values[METRIC_RX_PACKETS + path]++;
    registry.values[METRIC_RX_BYTES + path] += n;
}
void metrics_count_tx(enum metric_path path, uint64_t n)
{
    registry.values[METRIC_TX_PACKETS + path]++;
    registry.values[METRIC_TX_BYTES + path] += n;
}
void metrics_count_rx_batch(enum metric_path path, uint64_t packets, uint64_t bytes)
{
    registry.values[METRIC_RX_PACKETS + path] += packets;
    registry.values[METRIC_RX_BYTES + path] += bytes;
}
void metrics_count_tx_batch(enum metric_path path, uint64_t packets, uint64_t bytes)
{
    registry.values[METRIC_TX_PACKETS + path] += packets;
    registry.values[METRIC_TX_BYTES + path] += bytes;
}
static const char *const client_names[] = {
#define METRIC_NAME(id, name) name,
    CLIENT_METRICS(METRIC_NAME, METRIC_NAME) CLIENT_NETSTACK_GAUGES(METRIC_NAME)
#undef METRIC_NAME
#define METRIC_FEATURE_NAME(id, name, enabled) ((enabled) ? (name) : NULL),
        CLIENT_FEATURE_METRICS(METRIC_FEATURE_NAME, METRIC_FEATURE_NAME)
#undef METRIC_FEATURE_NAME
};
enum {
    GAUGE = 1,
    GAUGE_WHEN_SET
};
static const uint8_t client_gauges[METRIC_CLIENT_END] = {
#define METRIC_COUNTER(id, name)
#define METRIC_GAUGE(id, name) [METRIC_##id] = GAUGE,
    CLIENT_METRICS(METRIC_COUNTER, METRIC_GAUGE)
#define METRIC_FEATURE_COUNTER(id, name, enabled)
#define METRIC_FEATURE_GAUGE(id, name, enabled) METRIC_GAUGE(id, name)
        CLIENT_FEATURE_METRICS(METRIC_FEATURE_COUNTER, METRIC_FEATURE_GAUGE)
#undef METRIC_FEATURE_GAUGE
#undef METRIC_FEATURE_COUNTER
#undef METRIC_GAUGE
#undef METRIC_COUNTER
#define METRIC_LAZY_GAUGE(id, name) [METRIC_##id] = GAUGE_WHEN_SET,
            CLIENT_NETSTACK_GAUGES(METRIC_LAZY_GAUGE)
#undef METRIC_LAZY_GAUGE
};
/* The client metrics before the uploaded ones: the named counters, then the packet and
 * byte counters per path. */
static const char *const packet_names[] = {"recv_data", "recv_data_bytes", "send_data",
                                           "send_data_bytes"};

static struct metric_sample sample_at(size_t i)
{
    if (i < METRICS_CUSTOM_MTU_START) {
        size_t slot = i - METRICS_MTU_START;
        return (struct metric_sample){.key = tailcfg_wire_mtu_probes[slot],
                                      .value = registry.probes[slot]};
    }
    return registry.samples[i - METRICS_CUSTOM_MTU_START];
}
size_t metrics_client_count(void)
{
    return METRICS_FIXED_CLIENT_COUNT + registry.nuploads;
}
const char *metrics_client_name(size_t i, char name[METRICS_NAME_MAX])
{
    if (i < METRIC_CLIENT_END) {
        if (!registry.values[i] &&
            (client_gauges[i] == GAUGE_WHEN_SET ||
             (i >= METRIC_DNS_MODE_DIRECT && i <= METRIC_DNS_MODE_RESOLVED)))
            return NULL;
        if ((i >= METRIC_APPC_RATE_1 && i <= METRIC_APPC_ROUTES_OVER && !registry.appc_seen) ||
            (i == METRIC_TUN_TXQ_DROPS && !registry.tun_seen) ||
            (i == METRIC_UDP_RXQ_OVERFLOWS && !registry.udp_rxq_seen))
            return NULL;
        return client_names[i];
    }
    if (i >= METRICS_FIXED_CLIENT_COUNT)
        return registry.uploads[i - METRICS_FIXED_CLIENT_COUNT].name;
    if (i >= METRICS_MTU_START) {
        const struct metric_sample sample = sample_at(i);
        if (!sample.value)
            return NULL;
        int64_t key = sample.key;
        if (i < METRICS_UPNP_START)
            fmt(name, METRICS_NAME_MAX, "magicsock_recv_disco_peer_mtu_probes_by_mtu_%u",
                (unsigned)key);
        else
            fmt(name, METRICS_NAME_MAX, "portmap_upnp_errors_with_code_%s%llu",
                key < 0 ? "minus_" : "", key < 0 ? 0ULL - (uint64_t)key : (uint64_t)key);
        return name;
    }
    if (i >= METRIC_CLIENT_VALUES)
        return metrics_relay_client_name(i - METRIC_CLIENT_VALUES);
    i -= METRIC_CLIENT_END;
    static const char *const suffix[METRIC_PATHS] = {
#define METRIC_PATH_SUFFIX(id, label, rank, suffix) suffix,
        METRIC_PATH_NAMES(METRIC_PATH_SUFFIX)
#undef METRIC_PATH_SUFFIX
    };
    fmt(name, METRICS_NAME_MAX, "magicsock_%s_%s", packet_names[i / METRIC_PATHS],
        suffix[i % METRIC_PATHS]);
    return name;
}
uint64_t metrics_client_value(size_t i, int *gauge)
{
    *gauge = i < METRIC_CLIENT_END && client_gauges[i];
    const uint64_t *tx = registry.values + METRIC_TX_PACKETS;
    switch (i) {
    case METRIC_SEND_UDP:
        return tx[METRIC_PATH_IPV4] + tx[METRIC_PATH_IPV6];
    case METRIC_SEND_DERP:
        return tx[METRIC_PATH_DERP];
    case METRIC_SEND_PEER_RELAY:
        return tx[METRIC_PATH_RELAY4] + tx[METRIC_PATH_RELAY6];
    default:
        break;
    }
    if (i < METRIC_CLIENT_VALUES)
        return registry.values[i];
    if (i < METRICS_MTU_START)
        return metrics_relay_client_value(i - METRIC_CLIENT_VALUES, gauge);
    if (i < METRICS_FIXED_CLIENT_COUNT)
        return sample_at(i).value;
    /* The rest are uploads: i < metrics_client_count() keeps it below nuploads. */
    const struct uploaded_metric *u = &registry.uploads[i - METRICS_FIXED_CLIENT_COUNT];
    *gauge = u->gauge;
    return u->value;
}

/* The metric whose name follows previous in byte order, its name copied into next; or -1
 * after the last. */
static int next_by_name(const char *previous, char next[METRICS_NAME_MAX])
{
    int found = -1;
    for (size_t i = 0; i < metrics_client_count(); i++) {
        char name[METRICS_NAME_MAX];
        const char *s = metrics_client_name(i, name);
        if (s && strcmp(s, previous) > 0 && (found < 0 || strcmp(s, next) < 0)) {
            found = (int)i;
            fmt_copy(next, METRICS_NAME_MAX, s);
        }
    }
    return found;
}
size_t metrics_client_piece(char *out, size_t cap, struct metrics_client_cursor *cursor)
{
    if (cursor->done || !UTS_HAS_CLIENTMETRICS) {
        cursor->done = 1;
        return 0;
    }
    /* Names are unique, so each step walks the registry once for the next one. */
    char name[METRICS_NAME_MAX];
    size_t n = 0;
    for (int i; (i = next_by_name(cursor->previous, name)) >= 0;) {
        int gauge;
        uint64_t value = metrics_client_value((size_t)i, &gauge);
        size_t k = fmt(out + n, cap - n, "# TYPE %s %s\n%s %lld\n", name,
                       gauge ? "gauge" : "counter", name, (long long)value);
        if (k >= cap - n)
            return n ? n : cap;
        n += k;
        fmt_copy(cursor->previous, sizeof cursor->previous, name);
    }
    cursor->done = 1;
    return n;
}
size_t metrics_client(char *out, size_t cap)
{
    struct metrics_client_cursor cursor = {0};
    size_t n = metrics_client_piece(out, cap, &cursor);
    return cursor.done ? n : cap;
}

void metrics_drop_outbound(const struct packet *packet)
{
    unsigned id;
    struct netaddr dst = packet->dst;
    netaddr_unmap(&dst);
    if (packet->n < 20)
        id = METRIC_DROP_OUT_TOO_SHORT;
    else if (!packet->proto)
        id = METRIC_DROP_OUT_UNKNOWN;
    else if (netaddr_is_multicast(&dst))
        id = METRIC_DROP_OUT_MULTICAST;
    else if (packet_restricted_link_local(&dst, packet->dst.family))
        id = METRIC_DROP_OUT_LINK_LOCAL;
    else
        return;
    registry.values[id]++;
}

/* The user metrics' packet counters, in name order. Each is labelled by path, or by drop
 * reason when reasons_end is set. */
static const struct user_counter {
    const char *name, *help;
    uint16_t first;       /* the counter of the first path, or of the first reason */
    uint16_t reasons_end; /* the id after the last reason; 0 for a counter by path */
} user_counters[] = {
    {"inbound_bytes", "Counts the number of bytes received from other peers", METRIC_RX_BYTES, 0},
    {"inbound_dropped_packets",
     "Counts the number of dropped packets received by the node from other peers",
     METRIC_DROP_IN_ACL, METRIC_DROP_OUT_ERROR},
    {"inbound_packets", "Counts the number of packets received from other peers", METRIC_RX_PACKETS,
     0},
    {"outbound_bytes", "Counts the number of bytes sent to other peers", METRIC_TX_BYTES, 0},
    {"outbound_dropped_packets",
     "Counts the number of packets dropped while being sent to other peers", METRIC_DROP_OUT_ERROR,
     METRIC_END},
    {"outbound_packets", "Counts the number of packets sent to other peers", METRIC_TX_PACKETS, 0},
};

size_t metrics_user(char *out, size_t cap, const struct metrics_status *status)
{
    if (cap < METRICS_USER_MIN)
        return cap;
    size_t n = 0;
    if (!UTS_HAS_USERMETRICS)
        return n;
    if (UTS_HAS_ADVERTISEROUTES)
        n += fmt(
            out + n, cap - n,
            "# TYPE tailscaled_advertised_routes gauge\n# HELP tailscaled_advertised_routes "
            "Number of advertised network routes (e.g. by a subnet "
            "router)\ntailscaled_advertised_routes %u\n# TYPE "
            "tailscaled_approved_routes gauge\n# HELP tailscaled_approved_routes Number of "
            "approved network routes (e.g. by a subnet router)\ntailscaled_approved_routes %u\n",
            status->advertised, status->approved);
    if (UTS_HAS_HEALTH)
        n +=
            fmt(out + n, cap - n,
                "# TYPE tailscaled_health_messages "
                "gauge\n# HELP tailscaled_health_messages Number of health messages broken down by "
                "type.\ntailscaled_health_messages{type=\"warning\"} %u\n",
                status->warnings);
    n += fmt(out + n, cap - n,
             "# TYPE tailscaled_home_derp_region_id gauge\n# HELP tailscaled_home_derp_region_id "
             "DERP region ID of this node's home relay server\ntailscaled_home_derp_region_id %u\n",
             status->home);
    static const char *const paths[METRIC_PATHS] = {
#define METRIC_PATH_LABEL(id, label, rank, suffix) label,
        METRIC_PATH_NAMES(METRIC_PATH_LABEL)
#undef METRIC_PATH_LABEL
    };
    /* The paths by rank. Two rows with one rank fail the build (-Woverride-init), and a rank
     * past the last fails it too, so every rank names one path. */
    static const unsigned order[METRIC_PATHS] = {
#define METRIC_PATH_ORDER(id, label, rank, suffix) [rank] = METRIC_PATH_##id,
        METRIC_PATH_NAMES(METRIC_PATH_ORDER)
#undef METRIC_PATH_ORDER
    };
    static const char *const reasons[METRIC_REASONS] = {
#define METRIC_DROP_LABEL(id, label) label,
        METRIC_DROP_REASONS(METRIC_DROP_LABEL)
#undef METRIC_DROP_LABEL
    };
    for (size_t i = 0; i < sizeof user_counters / sizeof user_counters[0]; i++) {
        const struct user_counter *c = &user_counters[i];
        n += fmt(out + n, cap - n,
                 "# TYPE tailscaled_%s_total counter\n# HELP tailscaled_%s_total %s\n", c->name,
                 c->name, c->help);
        for (unsigned id = c->first; id < c->reasons_end; id++)
            if (registry.values[id] || id == METRIC_DROP_OUT_ERROR)
                n += fmt(out + n, cap - n, "tailscaled_%s_total{reason=\"%s\"} %llu\n", c->name,
                         reasons[id - METRIC_CLIENT_VALUES],
                         (unsigned long long)registry.values[id]);
        for (unsigned j = 0; !c->reasons_end && j < METRIC_PATHS; j++)
            n += fmt(out + n, cap - n, "tailscaled_%s_total{path=\"%s\"} %llu\n", c->name,
                     paths[order[j]], (unsigned long long)registry.values[c->first + order[j]]);
    }
    if (UTS_HAS_RELAYSERVER) {
        n += metrics_relay_user(out + n, cap - n);
        if (n >= cap)
            return cap;
    }
    if (n < cap)
        n += metrics_serve_write(out + n, cap - n);
    return n;
}

static int text_member(const char *s, size_t n, const char *key, char *out, size_t cap)
{
    size_t len;
    const char *v = json_value_member(s, n, key, &len);
    out[0] = 0;
    return v && !json_value_is_null(v, len) ? json_value_string(v, len, out, cap) : 0;
}
static const char *upload_one(const char *s, size_t n, char error[256])
{
    char name[METRICS_NAME_MAX], type[16], op[16];
    int64_t value = 0;
    size_t len;
    const char *v = json_value_member(s, n, "value", &len);
    if (*s != '{' || text_member(s, n, "name", name, sizeof name) ||
        text_member(s, n, "type", type, sizeof type) || text_member(s, n, "op", op, sizeof op) ||
        (v && json_parse_i64(v, len, &value)))
        return "invalid JSON body";
    if (!*name)
        return "invalid metric name";
    for (size_t i = 0; name[i]; i++)
        if (!(ascii_is_alnum(name[i]) || name[i] == '_'))
            return "invalid metric name";
    size_t slot = 0;
    while (slot < registry.nuploads && strcmp(registry.uploads[slot].name, name) != 0)
        slot++;
    if (slot == registry.nuploads) {
        for (size_t i = 0; i < METRICS_FIXED_CLIENT_COUNT; i++) {
            char scratch[METRICS_NAME_MAX];
            const char *registered = metrics_client_name(i, scratch);
            if (registered && !strcmp(registered, name)) {
                fmt(error, 256, "Already have a metric named %s", name);
                return error;
            }
        }
        if (strcmp(type, "counter") != 0 && strcmp(type, "gauge") != 0) {
            fmt(error, 256, "Unknown metric type %s", type);
            return error;
        }
        if (registry.nuploads == METRICS_UPLOAD_MAX)
            return "too many client metrics";
        memcpy(registry.uploads[slot].name, name, strlen(name) + 1);
        registry.uploads[slot].gauge = !strcmp(type, "gauge");
        registry.nuploads++;
    }
    if (!*op || !strcmp(op, "add"))
        registry.uploads[slot].value += (uint64_t)value;
    else if (!strcmp(op, "set"))
        registry.uploads[slot].value = (uint64_t)value;
    else {
        fmt(error, 256, "Unknown metric op %s", op);
        return error;
    }
    return NULL;
}
const char *metrics_upload(const char *body, size_t len, char error[256])
{
    if (!UTS_HAS_CLIENTMETRICS)
        return "client metrics omitted";
    if (!json_valid(body, len))
        return "invalid JSON body";
    while (len && ascii_is_json_space((unsigned char)*body)) {
        body++;
        len--;
    }
    if (json_value_is_null(body, len))
        return NULL;
    if (!len || *body != '[')
        return "invalid JSON body";
    size_t cursor = 0, n;
    const char *s;
    while ((s = json_value_item(body, len, &cursor, &n))) {
        const char *err = upload_one(s, n, error);
        if (err)
            return err;
    }
    return NULL;
}
