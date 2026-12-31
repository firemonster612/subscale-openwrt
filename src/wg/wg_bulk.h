/* Optional cipher helpers for direct WireGuard packet groups. */
#ifndef SUBSCALE_WG_BULK_H
#define SUBSCALE_WG_BULK_H
#include <stddef.h>
#include <stdint.h>
#ifndef WG_CRYPTO_WORKERS
#define WG_CRYPTO_WORKERS 3
#endif
/* The UTS_LEVEL a daemon runs at when its environment names none; make sets the tier's own. */
#ifndef WG_DEFAULT_LEVEL
#define WG_DEFAULT_LEVEL "balanced"
#endif
#if WG_CRYPTO_WORKERS
struct wg;
struct wg_endpoint;
struct wg_peer;
struct wg_work {
    uint8_t *buf;
    uint16_t n;
    uint8_t ok;
};
/* A group smaller than this goes packet by packet: dispatch would cost more than it saves. */
enum {
    WG_BULK_MIN_PACKETS = 8,
    WG_BULK_MIN_BYTES = 512
};
/* Returns the number of slots eligible for a bulk socket send, or zero. */
unsigned wg_send_run(struct wg *w, struct wg_peer *p, struct wg_work *jobs, unsigned count);
int wg_open_train(struct wg *w, uint8_t *buf, size_t n, size_t stride,
                  const struct wg_endpoint *src);
struct wg_udp_send {
    struct udp_batch *batch;
    int fd, sent, error;
};
/* Borrow the built batch for a single socket send on a live helper. Join before
 * consuming the result, changing the fd, or submitting another batch. */
int wg_workers_send(struct wg_udp_send *job);
void wg_workers_wait_send(void);
/* Join any outstanding send and free every helper cipher before retiring keys. */
void wg_bulk_drain(void);
/* Size the helpers for UTS_LEVEL, or WG_DEFAULT_LEVEL when it is unset or unknown. Returns the cipher threads the level lets a pipeline run
 * per ring (src/pipe): the helper limit at balanced and max, zero at eco. */
unsigned wg_workers_init(void);
void wg_workers_close(void);
int wg_workers_enabled(void);
#else
static inline void wg_bulk_drain(void)
{
}
static inline unsigned wg_workers_init(void)
{
    return 0;
}
static inline void wg_workers_close(void)
{
}
static inline int wg_workers_enabled(void)
{
    return 0;
}
#endif
#endif
