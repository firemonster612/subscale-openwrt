/* Fixed registry exports, bounded uploads and user-facing packet totals. Each case starts from
 * zeroed counters and an empty upload registry; only logtail_delta runs the delta encoder. */
#include "../support/check.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "metrics/metrics.h"
#include "metrics/metrics_testing.h"
#include "proto/packet.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

static const char *upload(const char *body)
{
    static char error[256];
    return metrics_upload(body, strlen(body), error);
}
static void run(void (*test)(void))
{
    metrics_test_reset();
    test();
}

/* The user metrics' text, its values and its path labels in name order. */
static void user_metrics(void)
{
    char text[8192];
    struct metrics_status status = {.home = 17, .warnings = 2, .advertised = 3, .approved = 1};
    metrics_count_rx(METRIC_PATH_IPV4, 1234);
    metrics_add(METRIC_DROP_IN_ACL, 2);
    metrics_add(METRIC_DROP_OUT_ERROR, 3);
    metrics_add(METRIC_DROP_OUT_MULTICAST, 1);
    size_t n = metrics_user(text, sizeof text, &status);
    CHECK(n < sizeof text);
    text[n] = 0;
    CHECK(strstr(text, "tailscaled_home_derp_region_id 17\n"));
    CHECK(strstr(text, "tailscaled_advertised_routes 3\n"));
    CHECK(strstr(text, "tailscaled_inbound_bytes_total{path=\"direct_ipv4\"} 1234\n"));
    CHECK(strstr(text, "tailscaled_inbound_dropped_packets_total{reason=\"acl\"} 2\n"));
    CHECK(strstr(text, "tailscaled_outbound_dropped_packets_total{reason=\"error\"} 3\n"));
    CHECK(strstr(text, "tailscaled_outbound_dropped_packets_total{reason=\"multicast\"} 1\n"));
    CHECK(strstr(text,
                 "tailscaled_inbound_bytes_total{path=\"derp\"} 0\n"
                 "tailscaled_inbound_bytes_total{path=\"direct_ipv4\"} 1234\n"
                 "tailscaled_inbound_bytes_total{path=\"direct_ipv6\"} 0\n"
                 "tailscaled_inbound_bytes_total{path=\"peer_relay_ipv4\"} 0\n"
                 "tailscaled_inbound_bytes_total{path=\"peer_relay_ipv6\"} 0\n"));
}

/* RunOut's pre-filter drops: multicast counts, a link-local unicast destination does not. */
static void drop_outbound(void)
{
    struct packet dropped = {
        .n = 40, .proto = PROTO_UDP, .dst = {.family = AF_INET, .ip = {224, 0, 0, 1}}};
    metrics_drop_outbound(&dropped);
    const uint8_t metadata_ip[] = {169, 254, 169, 254};
    memcpy(dropped.dst.ip, metadata_ip, sizeof metadata_ip);
    metrics_drop_outbound(&dropped);
    char text[8192];
    const struct metrics_status status = {0};
    size_t n = metrics_user(text, sizeof text, &status);
    CHECK(n < sizeof text);
    text[n] = 0;
    CHECK(strstr(text, "tailscaled_outbound_dropped_packets_total{reason=\"multicast\"} 1\n"));
    CHECK(!strstr(text, "link_local_unicast"));
}

static void upload_validation(void)
{
    CHECK(!upload("null"));
    CHECK(upload("{}"));
    CHECK(upload("["));
    CHECK(upload("[{\"name\":\"bad-name\",\"type\":\"counter\"}]"));
    CHECK(upload("[{\"name\":\"netcheck_report\",\"type\":\"counter\"}]"));
}

/* The client metrics come out in strictly increasing name order, each a TYPE line and its
 * value; text that does not fit fills the buffer. */
static void client_exposition(void)
{
    metrics_count_tx_batch(METRIC_PATH_IPV4, 3, 300);
    metrics_count_tx(METRIC_PATH_IPV6, 100);
    metrics_count_tx_batch(METRIC_PATH_DERP, 1, 100);
    metrics_count_tx(METRIC_PATH_RELAY4, 100);
    metrics_count_tx_batch(METRIC_PATH_RELAY6, 4, 400);
    CHECK(!upload("[{\"name\":\"test_counter\",\"type\":\"counter\",\"value\":7}]"));
    CHECK(!upload("[{\"name\":\"test_counter\",\"value\":3}]"));
    CHECK(!upload("[{\"name\":\"test_gauge\",\"type\":\"gauge\",\"op\":\"set\",\"value\":-2}]"));
    static char text[32768];
    char previous[128] = "";
    size_t n = metrics_client(text, sizeof text);
    CHECK(n < sizeof text);
    text[n] = 0;
    CHECK(strstr(text, "# TYPE test_counter counter\ntest_counter 10\n"));
    CHECK(strstr(text, "# TYPE test_gauge gauge\ntest_gauge -2\n"));
    CHECK(strstr(text, "# TYPE magicsock_send_udp counter\nmagicsock_send_udp 4\n"));
    CHECK(strstr(text, "# TYPE magicsock_send_derp counter\nmagicsock_send_derp 1\n"));
    CHECK(strstr(text, "# TYPE magicsock_send_peer_relay counter\nmagicsock_send_peer_relay 5\n"));
    size_t metrics = 0;
    for (char *line = text; *line; metrics++) {
        CHECK(!strncmp(line, "# TYPE ", 7));
        char *name = line + 7, *end = strchr(name, ' ');
        CHECK(end && (size_t)(end - name) < sizeof previous);
        *end = 0;
        CHECK(strcmp(previous, name) < 0);
        memcpy(previous, name, strlen(name) + 1);
        line = strchr(end + 1, '\n');
        CHECK(line && (line = strchr(line + 1, '\n')));
        line++;
    }
    CHECK(metrics > 2);
    CHECK(metrics_client(text, n) == n);
}

/* At most 32 uploaded metrics. */
static void upload_capacity(void)
{
    for (unsigned i = 0; i < 32; i++) {
        char body[128];
        fmt(body, sizeof body, "[{\"name\":\"capacity_%02u\",\"type\":\"counter\"}]", i);
        CHECK(!upload(body));
    }
    CHECK(upload("[{\"name\":\"capacity_overflow\",\"type\":\"counter\"}]"));
}

static void appc_buckets(void)
{
    if (!UTS_HAS_APPCONNECTORS)
        return;
    static char text[32768];
    CHECK(metrics_client(text, sizeof text) < sizeof text);
    CHECK(!strstr(text, "appc_store_routes_"));
    metrics_appc_sample(6, 10001);
    metrics_appc_sample(1001, 1);
    CHECK(metrics_client(text, sizeof text) < sizeof text);
    CHECK(strstr(text, "appc_store_routes_rate_10 1\n"));
    CHECK(strstr(text, "appc_store_routes_rate_over 1\n"));
    CHECK(strstr(text, "appc_store_routes_n_routes_over 1\n"));
    CHECK(strstr(text, "appc_store_routes_n_routes_1 1\n"));
    CHECK(strstr(text, "appc_store_routes_n_routes_10000 0\n"));
}

static void mtu_probe_series(void)
{
    for (uint32_t mtu = 2000; mtu < 2017; mtu++)
        metrics_disco_mtu(mtu);
    static const uint16_t probes[] = {1280, 1360, 1400, 1500, 8000, 9000};
    for (size_t i = 0; i < sizeof probes / sizeof *probes; i++)
        metrics_disco_mtu(probes[i]);
    metrics_disco_mtu(9000);
    static char text[65536];
    CHECK(metrics_client(text, sizeof text) < sizeof text);
    for (size_t i = 0; i < sizeof probes / sizeof *probes; i++) {
        char line[96];
        fmt(line, sizeof line, "magicsock_recv_disco_peer_mtu_probes_by_mtu_%u %u\n",
            (unsigned)probes[i], probes[i] == 9000 ? 2u : 1u);
        CHECK_ROW(line, strstr(text, line));
    }
    CHECK(strstr(text, "magicsock_recv_disco_peer_mtu_probes_by_mtu_2015 1\n"));
    CHECK(!strstr(text, "magicsock_recv_disco_peer_mtu_probes_by_mtu_2016 "));
    CHECK(strstr(text, "magicsock_max_peer_mtu_probed 9000\n"));
}

static void soap_fault_series(void)
{
    if (!UTS_HAS_PORTMAPPER)
        return;
    metrics_upnp_fault(-1);
    for (int64_t code = 700; code < 716; code++)
        metrics_upnp_fault(code);
    metrics_upnp_fault(-1);
    static char text[65536];
    CHECK(metrics_client(text, sizeof text) < sizeof text);
    CHECK(strstr(text, "portmap_upnp_errors_with_code_minus_1 2\n"));
    CHECK(strstr(text, "portmap_upnp_errors_with_code_714 1\n"));
    CHECK(!strstr(text, "portmap_upnp_errors_with_code_715 "));
}

/* EncodeLogTailMetricsDelta: names and values first, then increments, at most every 15 s. */
static void logtail_delta(void)
{
    if (!UTS_HAS_LOGTAIL)
        return;
    CHECK(!upload("[{\"name\":\"test_gauge\",\"type\":\"gauge\",\"op\":\"set\",\"value\":-2}]"));
    metrics_count_rx(METRIC_PATH_IPV4, 1234);
    char out[1024], want[128];
    CHECK(metrics_logtail_delta(out, sizeof out, 1000) && out[0] == 'N');
    CHECK(strstr(out, "magicsock_recv_data_bytes_ipv4S"));
    CHECK(strstr(out, "gauge_test_gauge"));
    unsigned wires = 0;
    for (const char *p = out; (p = strchr(p, 'S')); p++)
        wires++;
    CHECK(metrics_logtail_delta(out, sizeof out, 15999) == 0 && !*out);
    metric_inc(REBIND);
    sprintf(want, "N2cmagicsock_rebind_callsS%02x02", 2 * (wires + 1));
    CHECK(metrics_logtail_delta(out, sizeof out, 16000) && !strcmp(out, want));
    CHECK(metrics_logtail_delta(out, sizeof out, 31000) == 0); /* nothing changed */
    metrics_add(METRIC_REBIND, 2);
    sprintf(want, "I%02x04", 2 * (wires + 1));
    CHECK(metrics_logtail_delta(out, sizeof out, 46000) && !strcmp(out, want));
}

int main(void)
{
    if (UTS_HAS_USERMETRICS) {
        run(user_metrics);
        run(drop_outbound);
    }
    if (!UTS_HAS_CLIENTMETRICS)
        return 0;
    run(upload_validation);
    run(client_exposition);
    run(upload_capacity);
    run(appc_buckets);
    run(mtu_probe_series);
    run(soap_fault_series);
    run(logtail_delta);
    return 0;
}
