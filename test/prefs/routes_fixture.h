/* A prefs' AdvertiseRoutes as one JSON value, set and read through the Prefs codec, for
 * tests that store a list directly or compare one whole. */
#ifndef SUBSCALE_TEST_ROUTES_FIXTURE_H
#define SUBSCALE_TEST_ROUTES_FIXTURE_H
#include "../support/check.h"
#include "base/fmt.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <string.h>

/* Decodes routes, a JSON array or null, as p's AdvertiseRoutes; p has a route slot. */
static inline void routes_fixture_set(struct ipn_prefs *p, const char *routes)
{
    static char json[IPN_ROUTES_JSON + 32];
    size_t n = fmt(json, sizeof json, "{\"AdvertiseRoutes\":%s}", routes);
    CHECK(n < sizeof json && !ipn_prefs_parse(p, NULL, json, n));
}

/* p's AdvertiseRoutes as compact JSON, "null" when unset. The next call reuses the text. */
static inline const char *routes_fixture_get(const struct ipn_prefs *p)
{
    static char prefs[IPN_ROUTES_JSON + 4096], routes[IPN_ROUTES_JSON + 1];
    const struct ipn_prefs only = {.routes_slot = p->routes_slot}; /* p's list, nothing else */
    struct json_w w;
    json_w_init(&w, prefs, sizeof prefs);
    ipn_prefs_write(&w, &only, IPN_PREFS_RAW, NULL);
    size_t n;
    const char *v = json_value_member(prefs, w.len, "AdvertiseRoutes", &n);
    CHECK(!w.overflow && v && n < sizeof routes);
    memcpy(routes, v, n);
    routes[n] = 0;
    return routes;
}
#endif
