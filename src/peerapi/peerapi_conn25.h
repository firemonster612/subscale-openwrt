/* PeerAPI's transit IP registration endpoint. */
#ifndef SUBSCALE_PEERAPI_CONN25_H
#define SUBSCALE_PEERAPI_CONN25_H
struct peerapi_conn;
#ifndef UTS_OMIT_CONN25
void peerapi_conn25_register(struct peerapi_conn *c);
#else
static inline void peerapi_conn25_register(struct peerapi_conn *c)
{
    (void)c;
}
#endif
#endif
