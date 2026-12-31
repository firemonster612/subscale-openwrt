/* Private to src/derp/: derpconn.c (lifecycle and input), derpconn_tx.c (output),
 * derpconn_upgrade.c, and derpconn_tls.c's TLS policy, which derp_probe.c shares. */
#ifndef SUBSCALE_DERPCONN_INTERNAL_H
#define SUBSCALE_DERPCONN_INTERNAL_H
#include "derp/derpconn.h"
#include "proto/tls.h"
#include <stddef.h>
#include <stdint.h>

/* struct derpconn's state: derpconn_enter is the only writer, and derpconn_successors in
 * derpconn.c is the state diagram. The open states are in connection order. */
enum derpconn_state {
    DERPCONN_CLOSED,
    DERPCONN_DIALING,
    DERPCONN_HANDSHAKE,
    DERPCONN_UPGRADE,
    DERPCONN_FRAMES,
    DERPCONN_CONNECTED,
    DERPCONN_CLOSING /* closed inside its own feed: stream and TLS go when the feed returns */
};
/* Move c to next; aborts on a step the successor table does not allow. */
void derpconn_enter(struct derpconn *c, enum derpconn_state next);
/* derpconn_tls.c: tlsdial policy, including raw-certificate pins. hash is caller-owned
 * storage. -1 for a malformed pin. */
/* derpconn_upgrade.c: send the HTTP upgrade, entering UPGRADE, or FRAMES at once on a fast
 * start; nonzero on failure, with c->error set when the stream failed. */
int derpconn_upgrade(struct derpconn *c);
int derpconn_upgrade_feed(struct derpconn *c, const uint8_t *p, size_t n, size_t *used);
/* c's recorded failure, else code as a protocol failure. */
struct derpconn_error derpconn_failed(const struct derpconn *c, int code);
/* Closes c and reports error through its state callback. */
enum {
    DERPCONN_GREETING_INVALID = -45,
    DERPCONN_GREETING_SIZE = -46,
    DERPCONN_GREETING_EOF = -47,
    DERPCONN_UPGRADE_EOF = -48
};
struct derpconn_error derpconn_upgrade_eof_error(const struct derpconn *c);
void derpconn_packet_error(struct derpconn *c);
void derpconn_disconnect(struct derpconn *c, struct derpconn_error error);
/* Sends buffered output and sets the socket's epoll interest; -1 with c->error set. */
int derpconn_flush(struct derpconn *c);
/* TLS's transport callback: queues ciphertext (or plain bytes) and flushes. */
int derpconn_transport(void *ctx, const uint8_t *p, size_t n);
int derpconn_socket_write(void *ctx, const uint8_t *p, size_t n);
/* DERP's write callback: one frame at a time, through TLS unless plain_http. */
int derpconn_stream_write(void *ctx, const uint8_t *p, size_t n);
/* Feeds a large packet's producer into the write path while the TX buffer is empty. */
int derpconn_produce_more(struct derpconn *c);
/* Sends a waiting NotePreferred if the TX buffer has room; -1 when that closed c. */
int derpconn_note_pending(struct derpconn *c);

#endif
