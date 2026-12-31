/* Compare TCPForward PROXY wire bytes with the pinned Go encoder. */
#include "base/bytes.h"
#include "probe.h"
#include "serve/serve_proxy_protocol.h"
#include <string.h>
void probe_proxy_protocol(const struct probe_req *r)
{
    size_t n;
    const uint8_t *p = probe_field(r, "hex", &n);
    if (!p || n != 38) {
        probe_err("invalid");
        return;
    }
    struct netaddr src = {.family = p[1] == 4 ? AF_INET : AF_INET6, .port = be16(p + 34)};
    struct netaddr dst = {.family = src.family, .port = be16(p + 36)};
    memcpy(src.ip, p + 2, 16);
    memcpy(dst.ip, p + 18, 16);
    uint8_t out[128];
    probe_hex(out, serve_proxy_header(out, p[0], &src, &dst));
}
