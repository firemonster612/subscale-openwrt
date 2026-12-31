/* Independent bounded TLS, captive-portal and STUN probes for DERP diagnostics. */
#ifndef SUBSCALE_DERP_PROBE_H
#define SUBSCALE_DERP_PROBE_H
#include "derp/derpconn.h"
enum derp_probe_kind {
    DERP_PROBE_TLS4,
    DERP_PROBE_TLS6,
    DERP_PROBE_HTTP,
    DERP_PROBE_STUN4
};
enum derp_probe_stun_failure {
    DERP_STUN_TIMEOUT,
    DERP_STUN_SKIP,
    DERP_STUN_DNS,
    DERP_STUN_LISTEN,
    DERP_STUN_SEND
};
struct derp_probe_result {
    int error;
    const char *detail;
    struct netaddr mapped, target, local;
    enum derp_probe_stun_failure stun_failure;
    uint8_t connected;
};
typedef void derp_probe_cb(void *ctx, const struct derp_probe_result *result);
/* Borrow node and its strings until completion or cancellation. Two jobs total.
 * Completion is asynchronous; cancellation never calls the callback. */
int derp_probe(const struct derp_node *node, enum derp_probe_kind kind, uint16_t stun_port,
               derp_probe_cb *done, void *ctx);
void derp_probe_cancel(void *ctx);
#endif
