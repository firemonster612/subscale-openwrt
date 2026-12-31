/* Netmaps for tests, from whole JSON map responses that must parse. */
#ifndef SUBSCALE_TEST_NETMAP_FIXTURE_H
#define SUBSCALE_TEST_NETMAP_FIXTURE_H
#include "../support/check.h"
#include "netmap/netmap.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Feed one piece of a map response the test streams; netmap_end commits it. */
static inline void netmap_feed_text(struct netmap *map, const char *text)
{
    CHECK(!netmap_feed(map, (const uint8_t *)text, strlen(text)));
}
/* Apply one map response to map, as a later one in the same session. */
static inline void netmap_apply(struct netmap *map, const char *json, size_t n)
{
    CHECK(!netmap_feed(map, (const uint8_t *)json, n));
    CHECK(netmap_end(map) == 1);
}
/* A fresh map in arena from one map response. */
static inline void netmap_fixture(struct netmap *map, uint8_t *arena, size_t cap, const char *json,
                                  size_t n)
{
    netmap_init(map, arena, cap);
    netmap_apply(map, json, n);
}
#endif
