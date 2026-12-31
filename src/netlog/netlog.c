/* Start audit streams from the published netmap and flush active windows through logtail.
 * After Tailscale feature/netlog/netlog.go and wgengine/netlog/netlog.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "netlog/netlog.h"
#include "base/flag_env.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/random.h"
#include "logtail/logtail.h"
#include "netlog/netlog_record.h"
#include "netmap/netmap.h"
#include "netmap/netmap_key.h"
#include "netmap/netmap_metadata.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include "proto/packet.h"
#include "tailcfg/tailcfg.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>

enum {
    NETLOG_WINDOW_MS = 5000,
    NETLOG_SHUTDOWN_MS = 5000,
    NETLOG_UPLOADS = 2,
    NETLOG_ID_BYTES = 32,
    NETLOG_ID_TEXT = 2 * NETLOG_ID_BYTES + 1
};
_Static_assert((unsigned)LOGTAIL_ENTRY_MAX >= NETLOG_BODY_MAX, "audit window fits logtail scratch");
#define NETLOG_PATH "/c/tailtraffic.log.tailscale.io/"
enum {
    NETLOG_PATH_MAX = sizeof NETLOG_PATH + sizeof "?copyId=" + 2u * (size_t)NETLOG_ID_TEXT
};

static struct netlog_upload {
    char path[NETLOG_PATH_MAX];
    size_t len, orig_len;
    uint64_t retire_at;
    uint8_t *data;
} uploads[NETLOG_UPLOADS];
static struct {
    const struct netmap *map;
    netlog_route_fn *subnet;
    char path[NETLOG_PATH_MAX];
    uint32_t proc_id;
    uint64_t proc_seq, delay_ms;
    unsigned head, queued;
    int exit_flows, closing, sending;
    struct netlog_record record;
} netlog;

static void send_next(struct loop_timer *timer);
static void flush_window(struct loop_timer *timer);
static void retire_uploads(struct loop_timer *timer);
static struct loop_timer send_timer = {.cb = send_next};
static struct loop_timer window_timer = {.cb = flush_window};
static struct loop_timer retire_timer = {.cb = retire_uploads};

static void discard_head(void)
{
    struct netlog_upload *u = &uploads[netlog.head];
    munmap(u->data, u->orig_len ? u->orig_len : u->len);
    netlog.queued--;
    netlog.head = (netlog.head + 1) % NETLOG_UPLOADS;
}

static void resume_uploads(void)
{
    loop_timer_stop(&send_timer);
    if (netlog.queued)
        loop_timer_set(&send_timer, 0);
    else if (netlog.closing)
        loop_stop();
}

static void retire_uploads(struct loop_timer *timer)
{
    loop_timer_stop(timer);
    uint64_t now = loop_now();
    int expired = 0;
    while (netlog.queued) {
        uint64_t at = uploads[netlog.head].retire_at;
        if (!at)
            break;
        if (at > now) {
            loop_timer_set(&retire_timer, at - now);
            break;
        }
        if (netlog.sending) {
            logtail_audit_cancel();
            netlog.sending = 0;
        }
        discard_head();
        expired = 1;
    }
    if (expired)
        resume_uploads();
}

static void sent(unsigned status, uint64_t retry_ms, const char *error)
{
    (void)error;
    netlog.sending = 0;
    if (status == 200 || flag_env_no_logs_no_support()) {
        discard_head();
        resume_uploads();
        return;
    }
    loop_timer_set(&send_timer, logtail_retry_delay(retry_ms));
}

static void send_next(struct loop_timer *timer)
{
    (void)timer;
    if (!netlog.queued)
        return;
    if (flag_env_no_logs_no_support()) {
        discard_head();
        resume_uploads();
        return;
    }
    struct netlog_upload *u = &uploads[netlog.head];
    netlog.sending = 1;
    if (logtail_audit_post(u->path, u->data, &u->len, &u->orig_len, sent))
        sent(0, 0, "upload could not start");
}

static size_t encode_window(char *buf)
{
    struct timespec end = loop_wall_clock();
    struct json_w w;
    json_w_init(&w, buf, NETLOG_BODY_MAX - 1);
    json_arr(&w);
    json_obj(&w);
    struct timespec now = loop_wall_clock();
    logtail_write_metadata(&w, now.tv_sec, (uint32_t)now.tv_nsec, netlog.proc_id, netlog.proc_seq);
    netlog_record_json(&w, &netlog.record, end);
    json_obj_end(&w);
    json_arr_end(&w);
    if (w.overflow)
        return 0;
    buf[w.len - 1] = '\n';
    logtail_audit_tap(buf + 1, w.len - 1);
    buf[w.len++] = ']';
    return w.len;
}

static void queue_window(const char *buf, size_t len)
{
    if (netlog.queued == NETLOG_UPLOADS || flag_env_no_logs_no_support())
        return;
    uint8_t *data = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (data == MAP_FAILED)
        return;
    memcpy(data, buf, len);
    struct netlog_upload *u = &uploads[(netlog.head + netlog.queued) % NETLOG_UPLOADS];
    *u = (struct netlog_upload){.len = len, .data = data};
    memcpy(u->path, netlog.path, sizeof u->path);
    if (!netlog.queued)
        loop_timer_set(&send_timer, netlog.delay_ms);
    netlog.queued++;
}

static void flush_window(struct loop_timer *timer)
{
    (void)timer;
    loop_timer_stop(&window_timer);
    if (!netlog.record.flows)
        return;
    netlog.proc_seq++;
    char *buf = logtail_audit_buffer();
    size_t len = buf ? encode_window(buf) : 0;
    if (len)
        queue_window(buf, len);
    netlog.record.flows = 0;
}

void netlog_stop(void)
{
    if (!netlog.map)
        return;
    flush_window(NULL);
    netlog.map = NULL;
    uint64_t retire_at = loop_now() + NETLOG_SHUTDOWN_MS;
    for (unsigned i = 0; i < netlog.queued; i++) {
        struct netlog_upload *u = &uploads[(netlog.head + i) % NETLOG_UPLOADS];
        if (!u->retire_at)
            u->retire_at = retire_at;
    }
    if (netlog.queued && !retire_timer.when)
        loop_timer_set(&retire_timer, NETLOG_SHUTDOWN_MS);
    if (netlog.queued && !netlog.sending)
        loop_timer_set(&send_timer, 0);
}

static void shutdown_timeout(struct loop_timer *timer)
{
    (void)timer;
    loop_stop();
}

void netlog_shutdown(void)
{
    netlog_stop();
    if (!netlog.queued)
        return;
    struct loop_timer deadline = {.cb = shutdown_timeout};
    netlog.closing = 1;
    loop_timer_set(&deadline, NETLOG_SHUTDOWN_MS);
    (void)loop_run();
    loop_timer_stop(&deadline);
    loop_timer_stop(&send_timer);
    loop_timer_stop(&retire_timer);
    logtail_audit_cancel();
    netlog.sending = netlog.closing = 0;
    while (netlog.queued)
        discard_head();
}

static int id_hex(char id[NETLOG_ID_TEXT])
{
    uint8_t bytes[NETLOG_ID_BYTES];
    if (strlen(id) != 2 * sizeof bytes || hex_decode(bytes, id, 2 * sizeof bytes) ||
        !strcmp(id, LOGTAIL_ZERO_ID))
        return -1;
    hex_encode(id, bytes, sizeof bytes);
    return 0;
}

static int enabled(const struct netmap *map, char path[NETLOG_PATH_MAX])
{
    const struct nm_node *self = netmap_self(map);
    if (!self || flag_env_no_logs_no_support() ||
        !netmap_node_has_cap(map, self, TAILCFG_CAP_DATA_PLANE_AUDIT_LOGS))
        return 0;
    const char *disabled = flag_env_disabled_features();
    char name[FLAG_ENV_FEATURE_NAME_MAX];
    while (flag_env_next_disabled_feature(&disabled, name))
        if (!strcmp(name, "netlog"))
            return 0;
    char node[NETLOG_ID_TEXT], domain[NETLOG_ID_TEXT];
    size_t n;
    const char *raw = netmap_metadata(map, self, NM_META_DATA_PLANE_AUDIT_LOG_ID, &n);
    const struct nm_str domain_id = netmap_state(map)->domain_audit_log_id;
    if (!raw || json_value_string(raw, n, node, sizeof node) || id_hex(node) ||
        domain_id.len != 2 * NETLOG_ID_BYTES)
        return 0;
    fmt_copy(domain, sizeof domain, netmap_string(map, domain_id));
    if (id_hex(domain))
        return 0;
    fmt(path, NETLOG_PATH_MAX, NETLOG_PATH "%s?copyId=%s", node, domain);
    return 1;
}

void netlog_configure(const struct netmap *map, netlog_route_fn *subnet)
{
    char path[NETLOG_PATH_MAX] = "";
    if (!enabled(map, path)) {
        netlog_stop();
        return;
    }
    int exit_flows = netmap_node_has_cap(map, netmap_self(map), "log-exit-flows");
    if (!netlog.map || strcmp(path, netlog.path) != 0 || exit_flows != netlog.exit_flows) {
        netlog_stop();
        memcpy(netlog.path, path, sizeof netlog.path);
        random_bytes(&netlog.proc_id, sizeof netlog.proc_id);
        if (!netlog.proc_id)
            netlog.proc_id = 7;
        netlog.proc_seq = 0;
        netlog.exit_flows = exit_flows;
        netlog.delay_ms = logtail_flush_delay();
        log_printf("wgengine: Reconfig: starting up network logger");
    }
    netlog.map = map;
    netlog.subnet = subnet;
}

int netlog_active(void)
{
    return netlog.map != NULL;
}

static void count(const struct netlog_connection *conn, const struct nm_node *src,
                  const struct nm_node *dst, unsigned packs, size_t bytes, int receive)
{
    struct netlog_record *r = &netlog.record;
    const struct netmap *map = netlog.map;
    for (unsigned i = 0; i < 2; i++) {
        if (!r->flows) {
            netlog_record_begin(r, loop_wall_clock());
            if (netlog_record_node(r, map, netmap_self(map)))
                return;
            loop_timer_set(&window_timer, NETLOG_WINDOW_MS);
        }
        struct netlog_flow *flow = netlog_record_reserve(r, conn, map, src, dst);
        if (flow) {
            netlog_flow_count(flow, packs, bytes, receive);
            return;
        }
        flush_window(NULL);
    }
}

void netlog_virtual(const struct packet *packet, int receive)
{
    if (!netlog.map)
        return;
    struct netlog_connection conn = {.src = receive ? packet->dst : packet->src,
                                     .dst = receive ? packet->src : packet->dst,
                                     .proto = packet->proto,
                                     .traffic = NETLOG_EXIT};
    if (tailcfg_service_ip(&conn.dst))
        return;
    if (netlog.record.flows) {
        struct netlog_flow *flow = netlog_record_lookup(&netlog.record, &conn);
        if (flow) {
            netlog_flow_count(flow, 1, packet->n, receive);
            return;
        }
    }
    const struct nm_node *src = netmap_source_node(netlog.map, &conn.src);
    const struct nm_node *dst = netmap_source_node(netlog.map, &conn.dst);
    if (src == netmap_self(netlog.map)) {
        if (dst)
            conn.traffic = NETLOG_VIRTUAL;
        else if (netlog.subnet(&conn.dst))
            conn.traffic = NETLOG_SUBNET;
    } else if (dst && netlog.subnet(&conn.src)) {
        conn.traffic = NETLOG_SUBNET;
    }
    if (conn.traffic == NETLOG_EXIT && !netlog.exit_flows)
        conn.redact =
            NETLOG_REDACT_TUPLE | (src ? 0 : NETLOG_REDACT_SRC) | (dst ? 0 : NETLOG_REDACT_DST);
    count(&conn, src, dst, 1, packet->n, receive);
}

void netlog_physical(const struct node_public *peer, const struct netaddr *endpoint,
                     unsigned packets, size_t bytes, int receive)
{
    if (!netlog.map || !packets)
        return;
    const struct nm_node *node = netmap_peer(netlog.map, peer);
    if (!node)
        return;
    const struct nm_prefix *first = netmap_first(netlog.map, node->addresses);
    struct netlog_connection conn = {.dst = *endpoint, .traffic = NETLOG_PHYSICAL};
    if (first)
        conn.src = prefix_addr(&first->prefix);
    count(&conn, node, NULL, packets, bytes, receive);
}
