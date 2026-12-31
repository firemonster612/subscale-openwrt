/* Start, join and idle out the threads that serve one ring. */
#include "base/bell.h"
#include "base/loop.h"
#include "base/thread.h"
#include "crypto/crypto_aead.h"
#include "pipe/pipe_ring.h"
#include <openssl/evp.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

static int start(struct pipe_lane *l, void *(*run)(void *))
{
    atomic_init(&l->done, 0);
    if (thread_start(&l->thread, PIPE_STACK, run, l)) {
        EVP_CIPHER_CTX_free(l->cipher);
        return 0;
    }
    l->state = PIPE_THREAD_LIVE;
    return 1;
}
int pipe_crew_start(struct pipe_crew *c, void *ring, void *(*lane)(void *),
                    void *(*ordered)(void *))
{
    if (!pipe_crew_settled(c))
        return 0;
    for (unsigned i = 0; i < c->lanes; i++) {
        struct pipe_lane *l = &c->lane[i];
        *l = (struct pipe_lane){.cipher = crypto_aead_new(), .ring = ring, .index = i};
        if (!l->cipher || !start(l, lane))
            return 0;
    }
    c->ordered = (struct pipe_lane){.ring = ring};
    if (!start(&c->ordered, ordered))
        return 0;
    loop_timer_set(&c->idle, PIPE_IDLE_MS);
    return 1;
}
static int join(struct pipe_lane *l)
{
    if (l->state != PIPE_THREAD_LIVE)
        return l->state == PIPE_THREAD_NONE;
    if (!bell_take_within(&l->done, PIPE_JOIN_MS)) {
        pthread_detach(l->thread);
        l->state = PIPE_THREAD_STRANDED;
        return 0;
    }
    pthread_join(l->thread, NULL);
    l->state = PIPE_THREAD_NONE;
    return 1;
}
int pipe_crew_join_ordered(struct pipe_crew *c)
{
    return join(&c->ordered);
}
int pipe_crew_join_lanes(struct pipe_crew *c)
{
    int joined = 1;
    for (unsigned i = 0; i < PIPE_LANES; i++)
        joined &= join(&c->lane[i]);
    return joined;
}
static int settled(struct pipe_lane *l)
{
    if (l->state == PIPE_THREAD_STRANDED && atomic_load(&l->done) == 1)
        l->state = PIPE_THREAD_NONE;
    return l->state != PIPE_THREAD_STRANDED;
}
int pipe_crew_settled(struct pipe_crew *c)
{
    int all = settled(&c->ordered);
    for (unsigned i = 0; i < PIPE_LANES; i++)
        all &= settled(&c->lane[i]);
    return all;
}
int pipe_crew_idle(struct pipe_crew *c)
{
    uint64_t age = loop_now() - c->used;
    if (age >= PIPE_IDLE_MS)
        return 1;
    loop_timer_set(&c->idle, PIPE_IDLE_MS - age);
    return 0;
}
void pipe_lane_exit(struct pipe_lane *l)
{
    EVP_CIPHER_CTX_free(l->cipher);
    bell_ring(&l->done);
}
