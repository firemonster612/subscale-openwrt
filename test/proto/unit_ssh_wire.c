/* Exercise SSH field bounds and packet sequences, strict resets, tampering and size limits. */
#include "../support/check.h"
#include "base/bytes.h"
#include "base/fmt.h"
#include "proto/ssh_wire.h"
#include <stdint.h>
#include <string.h>

static void fields(void)
{
    uint8_t b[32];
    struct ssh_writer w = {.p = b, .cap = sizeof b};
    CHECK(!ssh_wire_put_u32(&w, UINT32_MAX));
    CHECK(!ssh_wire_put_string(&w, (struct ssh_slice){(const uint8_t *)"abc", 3}));
    CHECK(!ssh_wire_put_mpint(&w, (struct ssh_slice){(const uint8_t *)"\0\x80", 2}));
    struct ssh_slice in = {b, w.n}, v;
    uint32_t value;
    CHECK(!ssh_wire_u32(&in, &value) && value == UINT32_MAX);
    CHECK(!ssh_wire_string(&in, &v) && v.n == 3 && !memcmp(v.p, "abc", 3));
    CHECK(!ssh_wire_mpint(&in, &v) && v.n == 1 && v.p[0] == 128 && in.n == 0);
    put_be32(b, UINT32_MAX);
    in = (struct ssh_slice){b, sizeof b};
    CHECK(ssh_wire_string(&in, &v) == -1 && in.p == b);
    put_be32(b, 1);
    b[4] = 0;
    in = (struct ssh_slice){b, 5};
    CHECK(ssh_wire_mpint(&in, &v) == -1 && in.n == 5);
    CHECK(ssh_wire_names((struct ssh_slice){(const uint8_t *)"a,,b", 4}) == -1);
    CHECK(ssh_wire_names((struct ssh_slice){(const uint8_t *)"a,", 2}) == -1);
    CHECK(ssh_wire_names((struct ssh_slice){(const uint8_t *)"a\0b", 3}) == -1);
    w.n = 31;
    CHECK(ssh_wire_put_u32(&w, 1) == -1 && w.n == 31);
    CHECK(ssh_wire_put_string(&w, (struct ssh_slice){b, SIZE_MAX}) == -1);
}

static void transport(void)
{
    static uint8_t packet[SSH_PACKET_MAX + SSH_PACKET_OVERHEAD];
    uint8_t key[64] = {1}, pad[12] = {2};
    struct ssh_wire tx = {0}, rx = {0};
    struct ssh_slice payload;
    for (unsigned i = 0; i < 1000; i++) {
        size_t n = 1 + (i * 7919u) % 4096;
        memset(packet + 5, (int)(i & 255), n);
        int bytes = ssh_wire_seal(&tx, packet, sizeof packet, n, pad);
        CHECK(bytes > 0 && ssh_wire_size(&rx, packet) == bytes);
        CHECK(!ssh_wire_open(&rx, packet, (size_t)bytes, &payload));
        CHECK(payload.n == n && payload.p[0] == (i & 255) && tx.seq == rx.seq);
        if (i == 0) {
            CHECK(!ssh_wire_strict(&tx) && !ssh_wire_strict(&rx));
            ssh_wire_newkeys(&tx, key);
            ssh_wire_newkeys(&rx, key);
            CHECK(tx.seq == 0 && rx.seq == 0);
        }
        if (i == 400) {
            key[1]++;
            ssh_wire_newkeys(&tx, key);
            ssh_wire_newkeys(&rx, key);
            CHECK(!tx.seq && !rx.seq);
        }
    }
    memset(packet + 5, 3, 34995);
    int n = ssh_wire_seal(&tx, packet, sizeof packet, 34995, pad);
    CHECK(n == 35020 && !ssh_wire_open(&rx, packet, (size_t)n, &payload));
    CHECK(ssh_wire_seal(&tx, packet, sizeof packet, 34996, pad) == -1);
    CHECK(ssh_wire_seal(&tx, packet, sizeof packet, 0, pad) == -1);
    packet[5] = 99;
    n = ssh_wire_seal(&tx, packet, sizeof packet, 1, pad);
    packet[n - 1] ^= 1;
    CHECK(ssh_wire_open(&rx, packet, (size_t)n, &payload) == -1 && rx.failed);
    ssh_wire_newkeys(&rx, key);
    CHECK(ssh_wire_size(&rx, packet) == -1);
    tx.packets = UINT64_C(1) << 32;
    CHECK(ssh_wire_seal(&tx, packet, sizeof packet, 1, pad) == -1);
}

static void wrap_sequence(void)
{
    struct ssh_wire tx = {.seq = UINT32_MAX}, rx = {.seq = UINT32_MAX};
    uint8_t key[64] = {0}, pad[12] = {0}, packet[40] = {0};
    struct ssh_slice payload;
    ssh_wire_newkeys(&tx, key);
    ssh_wire_newkeys(&rx, key);
    packet[5] = 1;
    int n = ssh_wire_seal(&tx, packet, sizeof packet, 1, pad);
    CHECK(n > 0 && !ssh_wire_open(&rx, packet, (size_t)n, &payload));
    CHECK(tx.seq == 0 && rx.seq == 0);
    key[0]++;
    ssh_wire_newkeys(&tx, key);
    ssh_wire_newkeys(&rx, key);
    packet[5] = 2;
    n = ssh_wire_seal(&tx, packet, sizeof packet, 1, pad);
    CHECK(n > 0 && !ssh_wire_open(&rx, packet, (size_t)n, &payload));
}

static void malformed(void)
{
    uint8_t b[24] = {0};
    struct ssh_wire rx = {0};
    struct ssh_slice payload;
    put_be32(b, 12);
    b[4] = 4;
    CHECK(!ssh_wire_open(&rx, b, 16, &payload));
    if (SIZE_MAX > UINT32_MAX) {
        rx = (struct ssh_wire){0};
        CHECK(ssh_wire_open(&rx, b, (size_t)UINT32_MAX + 17, &payload) == -1);
    }
    rx = (struct ssh_wire){0};
    b[4] = 3;
    CHECK(ssh_wire_open(&rx, b, 16, &payload) == -1);
    rx = (struct ssh_wire){0};
    b[4] = 11;
    CHECK(ssh_wire_open(&rx, b, 16, &payload) == -1);
    rx = (struct ssh_wire){0};
    put_be32(b, 35001);
    CHECK(ssh_wire_size(&rx, b) == -1);
    put_be32(b, 13);
    CHECK(ssh_wire_size(&rx, b) == -1);
    CHECK(ssh_wire_strict(&rx) == -1);
}

int main(void)
{
    fields();
    transport();
    wrap_sequence();
    malformed();
    fd_printf(1, "size struct ssh_slice: %zu bytes\n", sizeof(struct ssh_slice));
    fd_printf(1, "size struct ssh_writer: %zu bytes\n", sizeof(struct ssh_writer));
    fd_printf(1, "size struct ssh_wire: %zu bytes\n", sizeof(struct ssh_wire));
    return 0;
}
