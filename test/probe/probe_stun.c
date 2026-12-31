/* STUN request and response differential probes. */
#include "base/bytes.h"
#include "probe.h"
#include "proto/stun.h"
#include <string.h>
void probe_stun_request(const struct probe_req *r)
{
    size_t n;
    const uint8_t *p = probe_field(r, "txid", &n);
    uint8_t out[40];
    if (!p || n != 12 || stun_request(out, sizeof(out), p) != 40) {
        probe_err("invalid");
        return;
    }
    probe_hex(out, sizeof(out));
}
void probe_stun_parse(const struct probe_req *r)
{
    size_t n;
    const uint8_t *p = probe_field(r, "hex", &n);
    uint8_t out[33] = {0};
    struct netaddr addr;
    if (!p) {
        probe_err("invalid");
        return;
    }
    out[0] = (uint8_t)stun_is(p, n);
    if (stun_parse(&addr, out + 2, p, n, NULL)) {
        probe_hex(out, 2);
        return;
    }
    out[1] = 1;
    out[14] = addr.family == AF_INET ? 4 : 6;
    memcpy(out + 15, addr.ip, addr.family == AF_INET ? 4 : 16);
    put_be16(out + 31, addr.port);
    /* A matching transaction must pass and a different one must fail. */
    uint8_t txid[12], expected[12];
    memcpy(expected, out + 2, 12);
    if (stun_parse(&addr, txid, p, n, expected)) {
        probe_err("transaction");
        return;
    }
    expected[0] ^= 1;
    if (!stun_parse(&addr, txid, p, n, expected)) {
        probe_err("transaction");
        return;
    }
    probe_hex(out, sizeof(out));
}
