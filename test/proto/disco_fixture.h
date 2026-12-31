/* Disco datagrams for tests of modules that pass them along without reading them. */
#ifndef SUBSCALE_TEST_DISCO_FIXTURE_H
#define SUBSCALE_TEST_DISCO_FIXTURE_H
#include "../support/check.h"
#include "proto/disco.h"
#include <stddef.h>
#include <stdint.h>
enum {
    DISCO_FIXTURE_PING_SIZE = DISCO_PING_SIZE
};
/* A Ping from a made-up sender, sealed with a made-up shared key, in out. */
static inline size_t disco_fixture_ping(uint8_t out[DISCO_FIXTURE_PING_SIZE])
{
    struct disco_public sender = {{1}};
    struct disco_shared shared = {{2}};
    static const struct disco_msg ping = {.type = DISCO_PING};
    int n = disco_seal(out, DISCO_FIXTURE_PING_SIZE, &sender, &shared, &ping);
    CHECK(n > 0);
    return (size_t)n;
}
/* Whether pkt[0, n) is a disco datagram. */
static inline int disco_fixture_is(const uint8_t *pkt, size_t n)
{
    return disco_is_packet(pkt, n);
}
#endif
