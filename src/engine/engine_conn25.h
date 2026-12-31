/* Apply conn25 translation and report an unmapped address to the sender. */
#ifndef SUBSCALE_ENGINE_CONN25_H
#define SUBSCALE_ENGINE_CONN25_H
#include <stdint.h>

struct filter;
struct node_public;
struct packet;

#ifndef UTS_OMIT_CONN25
int engine_conn25_filter_allow(const struct filter *filter, int direction, const struct packet *q);
int engine_conn25_in(const struct node_public *peer, struct packet *q, uint8_t *ip);
int engine_conn25_out(struct packet *q, uint8_t *ip);
#else
static inline int engine_conn25_filter_allow(const struct filter *filter, int direction,
                                             const struct packet *q)
{
    (void)filter;
    (void)direction;
    (void)q;
    return 0;
}
static inline int engine_conn25_in(const struct node_public *peer, struct packet *q, uint8_t *ip)
{
    (void)peer;
    (void)q;
    (void)ip;
    return 1;
}
static inline int engine_conn25_out(struct packet *q, uint8_t *ip)
{
    (void)q;
    (void)ip;
    return 1;
}
#endif
#endif
