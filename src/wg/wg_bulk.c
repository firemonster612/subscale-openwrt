/* Parallel transport for a single direct peer. Each call joins before running callbacks. */
#include "wg/wg_bulk.h"
#if WG_CRYPTO_WORKERS
#include "base/bytes.h"
#include "crypto/crypto.h"
#include "wg/wg.h"
#include "wg/wg_internal.h"
#include "wg/wg_workers.h"
#include <stdint.h>
#include <string.h>
enum {
    TRAIN_MAX_PACKETS = 64 /* the most a received UDP train hands one group */
};
static void run_group(const struct wg_group *g)
{
    wg_policy_group_done(g->count, wg_crypt_group(g));
}
unsigned wg_send_run(struct wg *w, struct wg_peer *p, struct wg_work *jobs, unsigned count)
{
    if (!count)
        return 0;
    struct wg_session *s = p->session;
    struct wg_keypair *k = s ? wg_slot_key(s, s->current) : NULL;
    if (count < WG_BULK_MIN_PACKETS || jobs[0].n < WG_BULK_MIN_BYTES ||
        !wg_keypair_sendable(w, k, count) || !wg_policy_group(w->now)) {
        for (unsigned i = 0; i < count; i++)
            (void)wg_send(w, p, jobs[i].buf, jobs[i].n, WG_PACKET_SIZE);
        return 0;
    }
    w->armed = 1;
    struct wg_group g = {jobs, count, WG_SEAL, k->remote, k->counter, k->send};
    k->counter += count;
    wg_sent(w, s, jobs[0].n);
    run_group(&g);
    for (unsigned i = 0; i < count; i++)
        wg_output_packet(w, s, jobs[i].buf, jobs[i].n);
    return wg_policy_sendable() ? count : 0;
}

int wg_open_train(struct wg *w, uint8_t *buf, size_t n, size_t stride,
                  const struct wg_endpoint *src)
{
    if (stride < WG_BULK_MIN_BYTES || stride > WG_PACKET_SIZE || n / stride < WG_BULK_MIN_PACKETS)
        return 0;
    struct wg_work jobs[TRAIN_MAX_PACKETS];
    if (n > sizeof jobs / sizeof jobs[0] * stride)
        return 0;
    unsigned count = (unsigned)((n + stride - 1) / stride);
    uint32_t rx = le32(buf + WG_MSG_RECEIVER);
    struct wg_peer *p = wg_lookup_index(w, rx);
    struct wg_session *s = p ? p->session : NULL;
    struct wg_keypair *k = s ? wg_slot_key(s, s->current) : NULL;
    if (!k || k->local != rx || w->now - k->created >= WG_REJECT_AFTER_TIME)
        return 0;
    for (unsigned i = 0; i < count; i++) {
        uint8_t *b = buf + i * stride;
        size_t left = n - i * stride;
        size_t len = left < stride ? left : stride;
        if (len < WG_TRANSPORT_SIZE || le32(b) != WG_MSG_TRANSPORT ||
            le32(b + WG_MSG_RECEIVER) != rx)
            return 0;
        jobs[i] = (struct wg_work){.buf = b, .n = len};
    }
    if (!wg_policy_group(w->now))
        return 0;
    uint8_t key[WG_KEY_SIZE];
    memcpy(key, k->receive, sizeof key);
    run_group(&(struct wg_group){jobs, count, WG_OPEN, 0, 0, key});
    for (unsigned i = 0; i < count; i++)
        if (jobs[i].ok)
            (void)wg_input_key(w, jobs[i].buf, jobs[i].n, src, key);
    crypto_wipe(key, sizeof key);
    return 1;
}
#endif
