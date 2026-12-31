/* Encode the reference TCPForward PROXY header with caller-selected addresses. */
#ifndef SUBSCALE_SERVE_PROXY_PROTOCOL_H
#define SUBSCALE_SERVE_PROXY_PROTOCOL_H
#include "base/netaddr.h"
enum {
    /* The longest header: v1's text line with two IPv6 addresses and ports. */
    SERVE_PROXY_HEADER_MAX = 128
};
/* Both addresses use the client's family; dst.port is the backend port.
 * Returns bytes written, or zero for disabled/unsupported versions. */
size_t serve_proxy_header(uint8_t out[SERVE_PROXY_HEADER_MAX], unsigned version,
                          const struct netaddr *src, const struct netaddr *dst);
#endif
