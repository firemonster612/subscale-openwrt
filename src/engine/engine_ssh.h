/* Translate SSH's tailnet port to the live, address-specific kernel listener. */
#ifndef SUBSCALE_ENGINE_SSH_H
#define SUBSCALE_ENGINE_SSH_H
#include "base/netaddr.h"
#include "proto/packet.h"
#include <stdint.h>

/* The callback returns the private port for this IP, or zero when disabled. */
void engine_ssh_hook(uint16_t (*port)(const struct netaddr *));
/* Call inbound after source validation and before TUN delivery, outbound before
 * filtering. Return 1 only for an inbound SSH interception. ip is q's buffer.
 * Without SSH (ts_omit_ssh) they do nothing and engine_ssh.c is not built. */
#ifndef UTS_OMIT_SSH
int engine_ssh_dnat(uint8_t *ip, struct packet *q);
void engine_ssh_snat(uint8_t *ip, struct packet *q);
#else
static inline int engine_ssh_dnat(uint8_t *ip, struct packet *q)
{
    (void)ip;
    (void)q;
    return 0;
}
static inline void engine_ssh_snat(uint8_t *ip, struct packet *q)
{
    (void)ip;
    (void)q;
}
#endif
#endif
