/* Compare SOCKS5 request decoding and reply encoding with the pinned Go codec. */
#include "base/fmt.h"
#include "probe.h"
#include "proxy/socks5.h"

void probe_socks5_request(const struct probe_req *r)
{
    size_t n;
    const uint8_t *p = probe_field(r, "hex", &n);
    struct socks5_request request;
    int size = p ? socks5_parse(p, n, &request) : -1;
    if (size <= 0) {
        probe_err("invalid");
        return;
    }
    char text[320];
    n = fmt(text, sizeof text, "%u\n%s\n%u\n%d", request.command, request.dst.host,
            request.dst.port, size);
    probe_hex((const uint8_t *)text, n);
}
void probe_socks5_reply(const struct probe_req *r)
{
    size_t n;
    const uint8_t *p = probe_field(r, "hex", &n);
    struct socks5_request request;
    if (!p || socks5_parse(p, n, &request) <= 0) {
        probe_err("invalid");
        return;
    }
    uint8_t reply[SOCKS5_MAX_FRAME];
    probe_hex(reply, socks5_reply(reply, request.command, &request.dst));
}
