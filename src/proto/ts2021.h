/* Sans-IO client handshake and bounded, incremental controlbase record transport. */
#ifndef SUBSCALE_TS2021_H
#define SUBSCALE_TS2021_H
#include "base/byte_sink.h"
#include "base/key.h"
#include "proto/noise.h"
enum {
    TS2021_INIT_SIZE = 101,
    TS2021_RESPONSE_SIZE = 51,
    TS2021_MAX_MESSAGE = 4096,
    TS2021_HEADER_SIZE = 3,
    TS2021_INIT_HEADER_SIZE = 5,
    TS2021_TAG_SIZE = 16,
    TS2021_RECORD_OVERHEAD = TS2021_HEADER_SIZE + TS2021_TAG_SIZE,
    TS2021_MAX_PLAINTEXT = TS2021_MAX_MESSAGE - TS2021_RECORD_OVERHEAD
};
enum ts2021_msg {
    TS2021_MSG_INITIATION = 1,
    TS2021_MSG_RESPONSE = 2,
    TS2021_MSG_RECORD = 4
};
struct ts2021 {
    union {
        struct {
            struct noise noise;
            uint8_t machine[32], ephemeral[32];
        } hs;
        struct {
            uint8_t tx[32], rx[32];
            uint64_t txnonce, rxnonce;
        } keys;
    } u;
    uint8_t hash[32], rx[TS2021_MAX_MESSAGE];
    size_t used;
    uint8_t ready, rxfailed, txfailed;
};
/* machine is this node's key and server control's; ephemeral must be freshly generated for
 * each connection, never reused (the reference makes it with key.NewMachine). init is sent
 * once, usually in the HTTP upgrade header. Returns 0 or -1. */
int ts2021_init(struct ts2021 *s, const struct machine_private *machine,
                const struct machine_public *server, const struct machine_private *ephemeral,
                uint16_t version, uint8_t init[TS2021_INIT_SIZE]);
/* Consumes arbitrary chunks, completes handshake, then delivers plaintext.
 * Empty records are ignored, as in Go Conn.Read. Errors are sticky. Neither read nor
 * ts2021_write's write may feed the same connection. */
int ts2021_feed(struct ts2021 *s, const uint8_t *p, size_t n, byte_sink_fn *read, void *ctx);
/* Splits like Go Conn.Write; a zero-length write emits nothing. scratch must
 * not overlap input or s. A write callback failure permanently disables TX. */
int ts2021_write(struct ts2021 *s, const uint8_t *p, size_t n, uint8_t scratch[TS2021_MAX_MESSAGE],
                 byte_sink_fn *write, void *ctx);
void ts2021_close(struct ts2021 *s);
#endif
