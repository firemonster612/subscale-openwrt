/* Control key discovery and HTTP-to-Noise upgrade, with all I/O caller-owned. */
#ifndef SUBSCALE_CTRLCONN_H
#define SUBSCALE_CTRLCONN_H
#include "base/byte_sink.h"
#include "base/key.h"
#include "proto/h2.h"
#include "proto/http1.h"
#include "proto/json.h"
#include "proto/ts2021.h"

struct ctrlconn_key {
    struct json_parser json;
    char scratch[69];
    struct machine_public key; /* control's, once found */
    uint8_t expect, found, object;
    size_t bytes;
};
void ctrlconn_key_init(struct ctrlconn_key *k);
/* Feed decoded /key response body, then n=0 for EOF. Returns JSON_*.
 * Only a nonzero publicKey in the JSON format can establish Noise. */
int ctrlconn_key_feed(struct ctrlconn_key *k, const uint8_t *p, size_t n);
int ctrlconn_key_request(const char *host, int64_t version, byte_sink_fn *write, void *ctx);

/* One bodyless HTTPS key request on a freshly initialized HTTP/2 connection. */
int ctrlconn_key_h2_request(struct h2_conn *h, const char *host, int64_t version);

struct ctrlconn {
    struct ts2021 transport;
    struct http1 http;
    uint8_t upgraded, protocol, connection, failed;
};
struct ctrlconn_keys {
    const struct machine_private *machine, *ephemeral;
    const struct machine_public *server;
};
/* Sends POST /ts2021 with a base64 initiation header. Keys and ephemeral obey
 * ts2021_init's contract. The caller supplies HTTP/TLS and connection lifetime. */
int ctrlconn_start(struct ctrlconn *c, const char *host, const struct ctrlconn_keys *keys,
                   uint16_t version, byte_sink_fn *write, void *ctx);
/* Preserves all bytes after HTTP headers, including a coalesced handshake and
 * encrypted early payload. read receives raw decrypted controlbase bytes;
 * optional EarlyNoise framing/JSON belongs to the HTTP/2 session's caller. */
int ctrlconn_feed(struct ctrlconn *c, const uint8_t *p, size_t n, byte_sink_fn *read, void *ctx);
/* Pass through the optional EarlyNoise JSON before the first HTTP/2 frame. Zero-init
 * before use. payload receives that JSON and an EOF, frame receives everything after it. */
struct ctrlconn_early {
    uint32_t remaining;
    uint8_t header[H2_FRAME_HEADER_SIZE], used, done;
};
int ctrlconn_early_feed(struct ctrlconn_early *early, const uint8_t *p, size_t n,
                        byte_sink_fn *payload, byte_sink_fn *frame, void *ctx);
#endif
