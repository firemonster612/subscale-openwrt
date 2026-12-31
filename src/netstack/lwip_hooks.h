/* Declare the keyed initial-sequence-number hook consumed by lwIP. */
#ifndef SUBSCALE_LWIP_HOOKS_H
#define SUBSCALE_LWIP_HOOKS_H
#include "lwip/ip_addr.h"
#include <stdint.h>

uint32_t netstack_lwip_isn(const ip_addr_t *local, uint16_t local_port, const ip_addr_t *remote,
                           uint16_t remote_port);
#endif
