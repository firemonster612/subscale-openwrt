/* Which size limit made the last MapResponse fail, for control's retry, log and health
 * warning. */
#ifndef SUBSCALE_NETMAP_LIMIT_H
#define SUBSCALE_NETMAP_LIMIT_H
struct netmap;

/* Why the last response failed for its size, until the next one starts. */
enum netmap_limit {
    NETMAP_FITS = 0,
    /* An update did not fit beside the published map. A fresh session's full map needs
     * about half the space, so it may. */
    NETMAP_LIMIT_UPDATE,
    /* More than NETMAP_MAX_PEERS peers, or a response too large to fit on its own. */
    NETMAP_LIMIT_PEERS,
    NETMAP_LIMIT_MEMORY
};
/* The limit and its text in *bound, as "peers (1024)". */
enum netmap_limit netmap_limit_exceeded(const struct netmap *m, const char **bound);
#endif
