/* Linux default-route UDP forwarding offload configuration. */
#ifndef SUBSCALE_UDP_GRO_H
#define SUBSCALE_UDP_GRO_H
#include <stddef.h>
/* Enable rx-udp-gro-forwarding and disable rx-gro-list on the default interface.
 * Empty warning on success, otherwise the reference's diagnostic text. */
void udp_gro_set(char *warning, size_t cap);
#endif
