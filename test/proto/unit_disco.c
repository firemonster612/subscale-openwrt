/* Discovery endpoint truncation preserves the first advertised addresses, and
 * a padded Ping opens incrementally only when every byte authenticates. */
/* Relay vectors from Tailscale disco/disco_test.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "../support/check.h"
#include "base/bytes.h"
#include "proto/disco.h"
#include <string.h>

static const struct disco_shared *stream_key(void *ctx, const struct disco_public *sender)
{
    return sender->b[0] == 9 ? ctx : NULL;
}

static void check_relay_vector(struct disco_msg *msg, const uint8_t *wire, size_t len)
{
    uint8_t out[166];
    CHECK(disco_marshal(out, sizeof out, msg) == (int)len);
    CHECK(!memcmp(out, wire, len));
    CHECK(disco_parse(msg, wire, len) == 0);
    CHECK(disco_marshal(out, sizeof out, msg) == (int)len);
    CHECK(!memcmp(out, wire, len));
}

static void test_relay_bind(void)
{
    uint8_t wire[74] = {[5] = 1, [9] = 2, [11] = 1, [12] = 2, [40] = 30, [41] = 31, 0,  1,  2,  3,
                        4,       5,       6,        7,        8,         9,         10, 11, 12, 13,
                        14,      15,      16,       17,       18,        19,        20, 21, 22, 23,
                        24,      25,      26,       27,       28,        29,        30, 31};
    struct disco_msg msg = {.bind = {.vni = 1,
                                     .generation = 2,
                                     .remote_key = {{[1] = 1, [2] = 2, [30] = 30, [31] = 31}}}};
    for (size_t i = 0; i < sizeof msg.bind.challenge; i++)
        msg.bind.challenge[i] = (uint8_t)i;
    for (uint8_t type = DISCO_BIND_UDP_RELAY_ENDPOINT; type <= DISCO_BIND_UDP_RELAY_ENDPOINT_ANSWER;
         type++) {
        msg.type = wire[0] = type;
        check_relay_vector(&msg, wire, sizeof wire);
    }
}

static void test_relay_allocation(void)
{
    uint8_t via[162] = {DISCO_CALL_ME_MAYBE_VIA,
                        [3] = 1,
                        [4] = 2,
                        [32] = 30,
                        [33] = 31,
                        [35] = 1,
                        [36] = 2,
                        [37] = 3,
                        [64] = 30,
                        [65] = 31,
                        [67] = 1,
                        [68] = 2,
                        [70] = 4,
                        [96] = 30,
                        [97] = 31,
                        [105] = 0x7b,
                        [108] = 0x01,
                        0xc8,
                        [114] = 0x3b,
                        0x9a,
                        0xca,
                        0x00,
                        0x00,
                        0x00,
                        0x00,
                        0x0d,
                        0xf8,
                        0x47,
                        0x58,
                        0x00,
                        [136] = 0xff,
                        0xff,
                        1,
                        2,
                        3,
                        4,
                        0x02,
                        0x37,
                        [144] = 0x20,
                        0x01,
                        [158] = 0x34,
                        0x56,
                        0x03,
                        0x15};
    struct disco_msg msg = {
        .type = DISCO_CALL_ME_MAYBE_VIA,
        .relay = {.server_key = {{[1] = 1, [2] = 2, [30] = 30, [31] = 31}},
                  .client_keys = {{{[1] = 1, [2] = 2, [3] = 3, [30] = 30, [31] = 31}},
                                  {{[1] = 1, [2] = 2, [4] = 4, [30] = 30, [31] = 31}}},
                  .lamport_id = 123,
                  .vni = 456,
                  .bind_lifetime = 1000000000,
                  .steady_state_lifetime = 60000000000},
        .nendpoints = 2,
        .endpoints = {{.family = AF_INET, .ip = {1, 2, 3, 4}, .port = 567},
                      {.family = AF_INET6, .ip = {0x20, 0x01, [14] = 0x34, 0x56}, .port = 789}}};
    check_relay_vector(&msg, via, sizeof via);
    CHECK(msg.endpoints[0].family == AF_INET && msg.endpoints[1].family == AF_INET6);

    uint8_t response[166] = {DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_RESPONSE, [5] = 1};
    memcpy(response + 6, via + 2, sizeof via - 2);
    msg.type = response[0];
    msg.generation = 1;
    check_relay_vector(&msg, response, sizeof response);

    uint8_t request[70] = {DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_REQUEST, [69] = 1};
    memcpy(request + 2, via + 34, 64);
    msg.type = request[0];
    msg.nendpoints = 0;
    check_relay_vector(&msg, request, sizeof request);
}

static void test_relay_endpoint_limit(void)
{
    uint8_t wire[6 + 124 + (DISCO_MAX_ENDPOINTS + 1) * 18] = {0};
    struct disco_msg msg;
    wire[0] = DISCO_CALL_ME_MAYBE_VIA;
    CHECK(disco_parse(&msg, wire, sizeof wire - 4) == DISCO_ERR_LIMIT);
    wire[0] = DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_RESPONSE;
    CHECK(disco_parse(&msg, wire, sizeof wire) == DISCO_ERR_LIMIT);
}

int main(void)
{
    test_relay_bind();
    test_relay_allocation();
    test_relay_endpoint_limit();
    uint8_t packet[2 + 100 * 18] = {DISCO_CALL_ME_MAYBE, 0};
    struct disco_msg msg;
    for (size_t i = 0; i < 100; i++) {
        packet[2 + i * 18] = 0x20;
        packet[2 + i * 18 + 15] = (uint8_t)i;
        put_be16(packet + 2 + i * 18 + 16, (uint16_t)(1000 + i));
    }
    CHECK(disco_parse(&msg, packet, sizeof packet) == 0);
    CHECK(msg.nendpoints == 64);
    for (size_t i = 0; i < 64; i++) {
        CHECK(msg.endpoints[i].family == AF_INET6);
        CHECK(!memcmp(msg.endpoints[i].ip, packet + 2 + i * 18, 16));
        CHECK(msg.endpoints[i].port == 1000 + i);
    }
    static uint8_t big[9000];
    static const struct disco_shared shared = {{7}};
    static const struct disco_public sender = {{9}};
    struct disco_msg ping = {
        .type = DISCO_PING, .txid = {1, 2, 3}, .node_key = {{4}}, .padding = sizeof big - 124};
    CHECK(disco_seal(big, sizeof big, &sender, &shared, &ping) == (int)sizeof big);
    for (int tamper = 0; tamper < 2; tamper++) {
        struct disco_stream s;
        big[sizeof big - 1] ^= (uint8_t)tamper;
        disco_stream_init(&s, sizeof big, stream_key, (void *)&shared);
        for (size_t at = 0; at < sizeof big; at += 1000)
            disco_stream_feed(&s, big + at, sizeof big - at < 1000 ? sizeof big - at : 1000);
        memset(&msg, 0, sizeof msg);
        CHECK(disco_stream_end(&s, &msg) == -tamper);
        if (!tamper)
            CHECK(!memcmp(msg.txid, ping.txid, 12) &&
                  !memcmp(msg.node_key.b, ping.node_key.b, 32) && msg.padding == ping.padding);
    }
    return 0;
}
