/* Feed the connection rejection tracker at the same points as tstun and pendopen. */
#ifndef SUBSCALE_ENGINE_CONNREJECT_H
#define SUBSCALE_ENGINE_CONNREJECT_H
#include <stddef.h>
#include <stdint.h>

struct packet;
#ifndef UTS_OMIT_CONNREJECT
void engine_connreject_sent(const struct packet *q, uint8_t reason);
void engine_connreject_recv(const struct packet *q, const uint8_t *body, size_t len);
void engine_connreject_syn(const struct packet *q);
void engine_connreject_reply(const struct packet *q);
void engine_connreject_clear_pending(void);
#else
static inline void engine_connreject_sent(const struct packet *q, uint8_t reason)
{
    (void)q;
    (void)reason;
}
static inline void engine_connreject_recv(const struct packet *q, const uint8_t *body, size_t len)
{
    (void)q;
    (void)body;
    (void)len;
}
static inline void engine_connreject_syn(const struct packet *q)
{
    (void)q;
}
static inline void engine_connreject_reply(const struct packet *q)
{
    (void)q;
}
static inline void engine_connreject_clear_pending(void)
{
}
#endif
#endif
