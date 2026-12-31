/* Encode PROXY protocol v1/v2 as emitted by v1.104.7 forwardTCPWithProxyProtocol.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "serve/serve_proxy_protocol.h"
#include "base/bytes.h"
#include "base/fmt.h"
#include "base/netaddr.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

size_t serve_proxy_header(uint8_t out[SERVE_PROXY_HEADER_MAX], unsigned version,
                          const struct netaddr *src, const struct netaddr *dst)
{
    int v4 = src->family == AF_INET;
    if (version == 1) {
        char source[NETADDR_TEXT_MAX], dest[NETADDR_TEXT_MAX];
        netaddr_format(src, source, sizeof source);
        netaddr_format(dst, dest, sizeof dest);
        return fmt((char *)out, SERVE_PROXY_HEADER_MAX, "PROXY TCP%d %s %s %u %u\r\n", v4 ? 4 : 6,
                   source, dest, src->port, dst->port);
    }
    if (version != 2)
        return 0;
    static const uint8_t signature[] = {13, 10, 13, 10, 0, 13, 10, 81, 85, 73, 84, 10};
    memcpy(out, signature, sizeof signature);
    out[12] = 0x21;
    out[13] = v4 ? 0x11 : 0x21;
    size_t n = netaddr_ip_len(src->family);
    put_be16(out + 14, (uint16_t)(2 * n + 4));
    memcpy(out + 16, src->ip, n);
    memcpy(out + 16 + n, dst->ip, n);
    put_be16(out + 16 + 2 * n, src->port);
    put_be16(out + 18 + 2 * n, dst->port);
    return 20 + 2 * n;
}
