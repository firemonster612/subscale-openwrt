/* Relay server user and client metrics after Tailscale net/udprelay/metrics.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/netaddr.h"
#include "metrics/metrics.h"
#include "metrics/metrics_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum {
    CONNECTING,
    OPEN,
    BYTES,
    TRANSPORT_PAIRS = NETADDR_SLOTS * NETADDR_SLOTS,
    PACKETS = BYTES + TRANSPORT_PAIRS,
    OVERFLOWS = PACKETS + TRANSPORT_PAIRS,
    RELAY_METRIC_TEXT_MAX = 1800,
};
static struct {
    uint64_t values[METRICS_RELAY_CLIENT_COUNT];
    uint8_t registered, running, overflow_enabled;
} relay_metrics;

void metrics_relay_start(void)
{
    memset(relay_metrics.values, 0, OVERFLOWS * sizeof *relay_metrics.values);
    relay_metrics.registered = relay_metrics.running = 1;
}

void metrics_relay_stop(void)
{
    /* clientmetric's aggregates unregister; the last user metric maps remain published. */
    relay_metrics.running = 0;
}

void metrics_relay_endpoint(enum metrics_relay_endpoint from, enum metrics_relay_endpoint to)
{
    if (from != METRICS_RELAY_CLOSED)
        relay_metrics.values[from - 1]--;
    if (to != METRICS_RELAY_CLOSED)
        relay_metrics.values[to - 1]++;
}

void metrics_relay_forward(int in_family, int out_family, size_t bytes)
{
    unsigned pair = netaddr_slot(in_family) * NETADDR_SLOTS + netaddr_slot(out_family);
    relay_metrics.values[BYTES + pair] += bytes;
    relay_metrics.values[PACKETS + pair]++;
}

void metrics_relay_overflow(uint32_t delta)
{
    relay_metrics.overflow_enabled = 1;
    relay_metrics.values[OVERFLOWS] += delta;
}

const char *metrics_relay_client_name(size_t index)
{
    static const char *const names[METRICS_RELAY_CLIENT_COUNT] = {
        "udprelay_endpoints_connecting",
        "udprelay_endpoints_open",
        "udprelay_forwarded_bytes_udp4_udp4",
        "udprelay_forwarded_bytes_udp4_udp6",
        "udprelay_forwarded_bytes_udp6_udp4",
        "udprelay_forwarded_bytes_udp6_udp6",
        "udprelay_forwarded_packets_udp4_udp4",
        "udprelay_forwarded_packets_udp4_udp6",
        "udprelay_forwarded_packets_udp6_udp4",
        "udprelay_forwarded_packets_udp6_udp6",
        "udprelay_rxq_overflows",
    };
    return index != OVERFLOWS || relay_metrics.overflow_enabled ? names[index] : NULL;
}

uint64_t metrics_relay_client_value(size_t index, int *gauge)
{
    *gauge = index < BYTES;
    return index == OVERFLOWS || relay_metrics.running ? relay_metrics.values[index] : 0;
}

static size_t user_forwarded(char *out, size_t cap, const char *unit, size_t first)
{
    size_t n = fmt(out, cap,
                   "# TYPE tailscaled_peer_relay_forwarded_%s_total counter\n"
                   "# HELP tailscaled_peer_relay_forwarded_%s_total Number of %s forwarded via "
                   "Peer Relay\n",
                   unit, unit, unit);
    static const char *const transports[NETADDR_SLOTS] = {"udp4", "udp6"};
    for (size_t in = 0; in < NETADDR_SLOTS; in++)
        for (size_t out_family = 0; out_family < NETADDR_SLOTS; out_family++)
            n += fmt(
                out + n, cap - n,
                "tailscaled_peer_relay_forwarded_%s_total{transport_in=\"%s\","
                "transport_out=\"%s\"} %llu\n",
                unit, transports[in], transports[out_family],
                (unsigned long long)relay_metrics.values[first + in * NETADDR_SLOTS + out_family]);
    return n;
}

size_t metrics_relay_user(char *out, size_t cap)
{
    if (!relay_metrics.registered)
        return 0;
    if (cap < RELAY_METRIC_TEXT_MAX)
        return cap;
    size_t n =
        fmt(out, cap,
            "# TYPE tailscaled_peer_relay_endpoints gauge\n"
            "# HELP tailscaled_peer_relay_endpoints Number of allocated Peer Relay endpoints\n"
            "tailscaled_peer_relay_endpoints{state=\"connecting\"} %llu\n"
            "tailscaled_peer_relay_endpoints{state=\"open\"} %llu\n",
            (unsigned long long)relay_metrics.values[CONNECTING],
            (unsigned long long)relay_metrics.values[OPEN]);
    n += user_forwarded(out + n, cap - n, "bytes", BYTES);
    n += user_forwarded(out + n, cap - n, "packets", PACKETS);
    return n;
}
