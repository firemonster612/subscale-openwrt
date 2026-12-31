/* TUN offload ops: split a virtio-net frame, coalesce a packet batch. */
#include "base/bytes.h"
#include "probe.h"
#include "proto/gro.h"
#include "proto/gso.h"
#include <stdlib.h>
#include <string.h>

/* The oracle transport uses little-endian virtio fields. The TUN uses host order. */
static void oracle_vnet_order(uint8_t hdr[VNET_HDR_LEN])
{
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    for (size_t i = 2; i < VNET_HDR_LEN; i += 2) {
        uint8_t byte = hdr[i];
        hdr[i] = hdr[i + 1];
        hdr[i + 1] = byte;
    }
#else
    (void)hdr;
#endif
}

/* Each packet as a 2-byte length and its bytes. */
void probe_tun_gso_split(const struct probe_req *r)
{
    size_t n;
    const uint8_t *raw = probe_field(r, "hex", &n);
    if (!raw || n < VNET_HDR_LEN) {
        probe_err("invalid");
        return;
    }
    uint8_t *frame = malloc(n);
    memcpy(frame, raw, n);
    oracle_vnet_order(frame);
    struct gso_frame f;
    if (gso_frame_init(&f, frame, n)) {
        free(frame);
        probe_err("invalid");
        return;
    }
    uint8_t *out = malloc((size_t)f.segments * (gso_frame_max(&f) + 2) + 1), *at = out;
    for (unsigned i = 0; i < f.segments; i++) {
        size_t len = gso_frame_segment(&f, i, at + 2);
        put_be16(at, (uint16_t)len);
        at += 2 + len;
    }
    probe_hex(out, (size_t)(at - out));
    free(out);
    free(frame);
}

/* Each write as its iovec count, then each iovec as a 2-byte length and its bytes. */
void probe_tun_gro(const struct probe_req *r)
{
    size_t n, noff;
    const uint8_t *pkts = probe_field(r, "pkts", &n), *off = probe_field(r, "off", &noff);
    if (!pkts || !off || noff != 1) {
        probe_err("invalid");
        return;
    }
    static struct gro g;
    uint8_t *copy = malloc(n + 1);
    g = (struct gro){.off = off[0]};
    for (size_t at = 0; at + 2 <= n && g.n < GRO_MAX_PACKETS;) {
        size_t len = be16(pkts + at);
        if (at + 2 + len > n)
            break;
        gro_add(&g, copy + at + 2, pkts + at + 2, len);
        at += 2 + len;
    }
    uint8_t *out = malloc(n * 2 + (size_t)g.n * (1 + 2 + VNET_HDR_LEN + 2 * GRO_MAX_IOV) + 1);
    uint8_t *w = out;
    for (unsigned i = 0; i < g.n; i++) {
        uint8_t hdr[VNET_HDR_LEN];
        struct iovec iov[GRO_MAX_IOV];
        unsigned k = gro_write(&g, i, hdr, iov);
        oracle_vnet_order(hdr);
        *w++ = (uint8_t)k;
        for (unsigned j = 0; j < k; j++) {
            put_be16(w, (uint16_t)iov[j].iov_len);
            memcpy(w + 2, iov[j].iov_base, iov[j].iov_len);
            w += 2 + iov[j].iov_len;
        }
    }
    probe_hex(out, (size_t)(w - out));
    free(out);
    free(copy);
}
