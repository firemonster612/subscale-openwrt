/* Race a DERP node's IPv4 and IPv6 TCP dials, within its shared dial timeout. */
#ifndef SUBSCALE_DERP_DIAL_H
#define SUBSCALE_DERP_DIAL_H
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/resolve.h"
#include <stdint.h>
struct derp_node;
struct outproxy;

typedef void derp_dial_done(void *ctx, int fd, int error);
struct derp_dial {
    struct loop_fd io[NETADDR_SLOTS];
    struct loop_timer timer;
    struct resolve_result addresses;
    const struct derp_node *node;
    const struct outproxy *proxy;
    derp_dial_done *done;
    void *ctx;
    unsigned next[NETADDR_SLOTS];
    struct netaddr failed_address;
    int error, first_error;
    uint8_t resolving;
};

/* Takes an idle race and borrows the node until done or cancel. The result is a
 * caller-owned fd or -1 with an errno. A nonzero deadline bounds DNS and TCP in
 * monotonic milliseconds, otherwise only TCP is timed. Always completes on the loop. */
void derp_dial_start(struct derp_dial *d, const struct derp_node *node, uint64_t deadline,
                     const struct outproxy *proxy, derp_dial_done *done, void *ctx);
void derp_dial_cancel(struct derp_dial *d);
/* The diagnostic detail for a failed dial, valid until the race is reused. */
const char *derp_dial_error_detail(const struct derp_dial *d, char *out, size_t cap);
static inline int derp_dial_resolving(const struct derp_dial *d)
{
    return d->resolving;
}
#endif
