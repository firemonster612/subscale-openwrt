/* Exercise the bounded SSH packet and key-exchange codec through cprobe. */
#include "base/bytes.h"
#include "probe.h"
#include "proto/ssh_kex.h"
#include "proto/ssh_wire.h"
#include <string.h>

static void packet_op(const struct probe_req *r, int open)
{
    size_t kn, sn, pn, n;
    const uint8_t *key = probe_field(r, "key", &kn);
    const uint8_t *seq = probe_field(r, "seq", &sn);
    const uint8_t *padding = probe_field(r, "padding", &pn);
    const uint8_t *input = probe_field(r, "hex", &n);
    static uint8_t packet[SSH_PACKET_MAX + SSH_PACKET_OVERHEAD];
    if (kn != 64 || sn != 4 || pn != 12 || !input || n > SSH_PACKET_MAX + (open ? 20 : 0)) {
        probe_err("invalid");
        return;
    }
    struct ssh_wire s = {.seq = be32(seq)};
    ssh_wire_newkeys(&s, key);
    if (open) {
        memcpy(packet, input, n);
        struct ssh_slice payload;
        if (ssh_wire_open(&s, packet, n, &payload))
            probe_err("invalid");
        else
            probe_hex(payload.p, payload.n);
    } else {
        memcpy(packet + 5, input, n);
        int bytes = ssh_wire_seal(&s, packet, sizeof packet, n, padding);
        if (bytes < 0)
            probe_err("invalid");
        else
            probe_hex(packet, (size_t)bytes);
    }
}

void probe_ssh_packet_seal(const struct probe_req *r)
{
    packet_op(r, 0);
}

void probe_ssh_packet_open(const struct probe_req *r)
{
    packet_op(r, 1);
}

void probe_ssh_kexinit_parse(const struct probe_req *r)
{
    size_t n;
    const uint8_t *p = probe_field(r, "hex", &n);
    struct ssh_kexinit k;
    static uint8_t out[SSH_PACKET_MAX];
    struct ssh_writer w = {out, 0, sizeof out};
    if (ssh_kex_parse(&k, (struct ssh_slice){p, n})) {
        probe_err("invalid");
        return;
    }
    for (size_t i = 0; i < 10; i++)
        if (ssh_wire_put_string(&w, k.lists[i])) {
            probe_err("invalid");
            return;
        }
    out[w.n++] = k.follows;
    probe_hex(out, w.n);
}

void probe_ssh_kex_hash(const struct probe_req *r)
{
    static const char *const names[] = {"vc", "vs", "ic", "is", "host", "qc", "qs", "secret"};
    struct ssh_kex_hash_input input = {0};
    size_t mn, sn;
    const uint8_t *method = probe_field(r, "method", &mn);
    const uint8_t *session = probe_field(r, "session", &sn);
    if (mn != 1 || sn != 32) {
        probe_err("invalid");
        return;
    }
    input.method = (enum ssh_kex_method)method[0];
    for (size_t i = 0; i < 8; i++)
        input.fields[i].p = probe_field(r, names[i], &input.fields[i].n);
    uint8_t out[416];
    crypto_sha256_ctx ctx;
    if (ssh_kex_hash_start(&ctx, &input) || ssh_kex_hash_finish(out, &ctx, &input)) {
        probe_err("invalid");
        return;
    }
    for (size_t i = 0; i < 6; i++)
        if (ssh_kex_derive(out + 32 + i * 64, 64, &input, out, session, (uint8_t)('A' + i))) {
            probe_err("invalid");
            return;
        }
    probe_hex(out, sizeof out);
}
