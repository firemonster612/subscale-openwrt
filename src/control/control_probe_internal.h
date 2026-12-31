/* Individual connections and the single HTTP exchange used by a standalone control probe. */
#ifndef SUBSCALE_CONTROL_PROBE_INTERNAL_H
#define SUBSCALE_CONTROL_PROBE_INTERNAL_H
#include "base/loop.h"
#include "base/resolve.h"
#include "base/stream.h"
#include "control/control_dial.h"
#include "control/control_probe.h"
#include "outproxy/outproxy.h"
#include "proto/ctrlconn.h"
#include "proto/http1.h"
#include "proto/tls.h"
#include "proto/ts2021.h"
#include <stddef.h>
#include <stdint.h>

enum probe_route {
    PROBE_KEY,
    PROBE_HTTP,
    PROBE_HTTPS
};
enum probe_phase {
    PROBE_WAIT,
    PROBE_RESOLVE,
    PROBE_TCP,
    PROBE_PROXY,
    PROBE_ACE_TLS,
    PROBE_CONNECT,
    PROBE_TLS,
    PROBE_REQUEST,
    PROBE_DONE
};
struct probe_group;
struct probe_path {
    struct probe_group *group;
    const struct control_probe *probe;
    const struct control_probe_candidate *candidate;
    struct loop_fd io;
    struct loop_timer start, next_ip;
    struct stream_queue tx;
    struct resolve_result ips;
    struct tls_conn outer, inner;
    struct ctrlconn noise;
    struct http1 connect;
    char dial_to[CONTROL_AUTHORITY_CAP], authority[CONTROL_AUTHORITY_CAP];
    char error[512];
    const struct outproxy *proxy;
    struct outproxy_stream *proxy_stream;
    const char *ace;
    unsigned address_index;
    uint16_t port, dial_port;
    enum probe_route route;
    enum probe_phase phase;
    uint8_t tx_buffer[8192], outer_scratch[TLS_BUFFER_SIZE], inner_scratch[TLS_BUFFER_SIZE];
};
void control_probe_path_schedule(struct probe_path *path, uint64_t delay);
void control_probe_path_begin(struct probe_path *path);
void control_probe_path_close(struct probe_path *path);
void control_probe_path_log_addresses(const struct probe_path *path, const char *dial);
void control_probe_path_finished(struct probe_path *path);
int control_probe_path_write(void *ctx, const uint8_t *bytes, size_t n);

/* Key fetching and whoami need one HTTP session each. Only the winning Noise path uses it. */
int control_probe_begin_key(struct probe_path *path, int h2);
int control_probe_begin_whoami(struct probe_path *path);
int control_probe_response_feed(void *ctx, const uint8_t *bytes, size_t n);
int control_probe_whoami_feed(void *ctx, const uint8_t *bytes, size_t n);
void control_probe_response_init(struct control_probe_result *result);
int control_probe_response_done(void);
int control_probe_response_key(struct machine_public *key);
int control_probe_path_won(struct probe_path *path);
#endif
