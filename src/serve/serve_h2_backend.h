/* State shared by the HTTP/2 backend pool and its request streams. */
#ifndef SUBSCALE_SERVE_H2_BACKEND_H
#define SUBSCALE_SERVE_H2_BACKEND_H
#include "serve/serve_h2_internal.h"
#include <stdint.h>

struct serve_h2_gzip;
struct serve_h2_backend {
    struct serve_h2_connection *session;
    struct serve_http_conn *http;
    struct serve_h2_gzip *gzip;
    uint8_t *data;
    size_t header_cost;
    int32_t id;
    uint32_t close_code;
    uint16_t received, offset, head_write_end, trailer_len;
    uint8_t end, closed, failed, stop_upload, requested_gzip, bodyless, head_started, finishing;
};
struct serve_h2_connection {
    struct serve_stream socket;
    struct serve_h2_wire io;
    struct serve_h2_backend *requests[SERVE_H2_STREAMS];
    char host[sizeof((struct serve_http_conn *)0)->backend.name];
    size_t head_used;
    int32_t last_id, opening_id;
    uint32_t goaway_code;
    enum serve_backend_scheme scheme;
    uint8_t count, active, settings, draining, failed;
    /* HTTP/2 forbids interleaving header blocks on a connection. Initial response
     * headers use this buffer so a retry still has its rewritten request head. */
    char head[SERVE_HEAD_MAX];
};
void serve_h2_pool_detach(struct serve_h2_backend *b);
void serve_h2_pool_wake(struct serve_h2_connection *p);
void serve_h2_pool_waiters(struct serve_h2_connection *p);
unsigned serve_h2_pool_limit(struct serve_h2_connection *p);
int serve_h2_backend_wire(struct serve_h2_connection *p);
int serve_h2_http1_request(struct serve_http_conn *c);
ssize_t serve_h2_http1_upload(struct serve_http_conn *c, uint8_t *out, size_t cap);
int serve_h2_http1_response(struct serve_h2_backend *b, int count, uint8_t flags);
int serve_h2_http1_trailers(struct serve_h2_backend *b);
enum serve_step serve_h2_http1_flush(struct serve_h2_backend *b);
enum serve_step serve_h2_http1_finish(struct serve_h2_backend *b);
#endif
