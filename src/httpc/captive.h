/* Captive portal endpoints and their bounded HTTP checks. */
#ifndef SUBSCALE_CAPTIVE_H
#define SUBSCALE_CAPTIVE_H
#include "httpc/httpc.h"
#include "proto/http1.h"
#include <stdint.h>

enum {
    CAPTIVE_PROBES = 5,
    CAPTIVE_TIMEOUT_MS = 3000,
    CAPTIVE_TX_SIZE = 256
};
struct netmap;
struct captive_probe {
    struct http1_captive head;
    char host[sizeof "controlplane.tailscale.com"];
    char challenge[sizeof "ts_255.255.255.255"];
    uint8_t answered, accepted;
};
#ifndef UTS_OMIT_CAPTIVEPORTAL
/* Writes up to CAPTIVE_PROBES borrowed host strings, in preferred probe order. */
unsigned captive_endpoints(const struct netmap *map, uint16_t preferred, const char **hosts);
/* The probe copies host. tx holds at least CAPTIVE_TX_SIZE bytes. done receives probe as ctx. */
int captive_probe_start(struct captive_probe *probe, struct httpc *c, const char *host, uint32_t ms,
                        httpc_done_fn *done, uint8_t *tx);
int captive_probe_found(const struct captive_probe *probe, unsigned status);
#else
static inline unsigned captive_endpoints(const struct netmap *map, uint16_t preferred,
                                         const char **hosts)
{
    (void)map;
    (void)preferred;
    (void)hosts;
    return 0;
}
static inline int captive_probe_start(struct captive_probe *probe, struct httpc *c,
                                      const char *host, uint32_t ms, httpc_done_fn *done,
                                      uint8_t *tx)
{
    (void)probe;
    (void)c;
    (void)host;
    (void)ms;
    (void)done;
    (void)tx;
    return -1;
}
static inline int captive_probe_found(const struct captive_probe *probe, unsigned status)
{
    (void)probe;
    (void)status;
    return 0;
}
#endif
#endif
