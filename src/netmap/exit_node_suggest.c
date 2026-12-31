/* Suggest an exit node by recent DERP latency, then geographic distance and priority.
 * After Tailscale v1.104.7 ipnlocal.suggestExitNodeUsingDERP.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/ascii.h"
#include "netmap/exit_node.h"
#include "netmap/netmap.h"
#include "netmap/netmap_traffic.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include <float.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>

#include <string.h>

static bool can_reach(const struct netmap *m, const struct nm_node *n, const struct exit_suggest *s)
{
    const struct nm_node *self = netmap_self(m);
    return n->online == NETMAP_ONLINE ||
        (!s->routecheck_enabled && netmap_node_has_cap(m, self, "client-side-reachability") &&
         !netmap_node_has_cap(m, self, "client-side-reachability-routecheck"));
}

static bool offered(const struct netmap *m, const struct nm_node *n, const struct exit_suggest *s)
{
    if (s->allowed && !s->allowed(netmap_string(m, n->stable_id)))
        return false;
    return exit_node_offered(m, n) && netmap_node_has_cap(m, n, "suggest-exit-node");
}

static bool eligible(const struct netmap *m, const struct nm_node *n, const struct exit_suggest *s)
{
    return can_reach(m, n, s) && offered(m, n, s);
}

/* Locale-independent coordinate from a validated JSON number. */
static double coordinate(const char *text, size_t len)
{
    double value = 0, scale = 1;
    size_t i = 0;
    int negative = len && text[0] == '-';
    i += negative;
    for (; i < len && ascii_is_digit(text[i]); i++)
        value = value * 10 + text[i] - '0';
    if (i < len && text[i] == '.') {
        for (i++; i < len && ascii_is_digit(text[i]); i++) {
            scale *= 0.1;
            value += (text[i] - '0') * scale;
        }
    }
    if (i < len && (text[i] == 'e' || text[i] == 'E')) {
        i++;
        int minus = i < len && text[i] == '-';
        if (i < len && (text[i] == '-' || text[i] == '+'))
            i++;
        unsigned exponent = 0;
        for (; i < len && exponent < 400; i++)
            exponent = exponent * 10 + (unsigned)(text[i] - '0');
        if (exponent > 400)
            exponent = 400;
        while (exponent--)
            value *= minus ? 0.1 : 10;
    }
    return negative ? -value : value;
}

static void location_parse(struct exit_location *loc, const char *json, size_t len)
{
    memset(loc, 0, sizeof *loc);
    size_t cursor = 0, n;
    char key[32];
    const char *v;
    while (json && (v = json_value_next(json, len, &cursor, key, sizeof key, &n))) {
        if (!strcmp(key, "Country"))
            (void)json_value_string(v, n, loc->country, sizeof loc->country);
        else if (!strcmp(key, "CountryCode"))
            (void)json_value_string(v, n, loc->country_code, sizeof loc->country_code);
        else if (!strcmp(key, "City"))
            (void)json_value_string(v, n, loc->city, sizeof loc->city);
        else if (!strcmp(key, "CityCode"))
            (void)json_value_string(v, n, loc->city_code, sizeof loc->city_code);
        else if (!strcmp(key, "Priority"))
            (void)json_parse_i64(v, n, &loc->priority);
        else if (!strcmp(key, "Latitude"))
            loc->latitude = coordinate(v, n);
        else if (!strcmp(key, "Longitude"))
            loc->longitude = coordinate(v, n);
    }
}

static double distance(const struct exit_location *a, const struct exit_location *b)
{
    const double radians = 3.14159265358979323846 / 180;
    double lat = sin((a->latitude - b->latitude) * radians / 2);
    double lon = sin((a->longitude - b->longitude) * radians / 2);
    double h = lat * lat + cos(a->latitude * radians) * cos(b->latitude * radians) * lon * lon;
    return 6371000 * 2 * atan2(sqrt(h), sqrt(1 - h));
}

static int peer_location(const struct netmap *m, const struct nm_node *n, struct exit_location *loc)
{
    size_t len = 0;
    const char *json = exit_node_location(m, n, &len);
    location_parse(loc, json, len);
    return json && *json == '{';
}

static int first_in_region(const struct netmap *m, const struct nm_node *node,
                           const struct exit_suggest *s)
{
    for (const struct nm_node *n = netmap_first(m, netmap_state(m)->peers); n;
         n = netmap_next(m, n)) {
        if (n == node)
            return 1;
        if (n->home_derp == node->home_derp && eligible(m, n, s))
            return 0;
    }
    return 0;
}

static int64_t choose_region(const struct netmap *m, const struct exit_suggest *s)
{
    uint32_t lowest = 0, count = 0;
    int64_t region = 0, fallback = 0;
    for (const struct nm_node *n = netmap_first(m, netmap_state(m)->peers); n;
         n = netmap_next(m, n)) {
        if (!n->home_derp || !eligible(m, n, s) || !first_in_region(m, n, s))
            continue;
        if (!s->random(++count))
            fallback = n->home_derp;
        uint32_t lat = s->latency((uint16_t)n->home_derp);
        if (lat && (!lowest || lat < lowest || (lat == lowest && n->home_derp < region))) {
            lowest = lat;
            region = n->home_derp;
        }
    }
    return region ? region : fallback;
}

static const struct nm_node *steered(const struct netmap *m, const struct nm_node *self,
                                     const struct exit_suggest *s)
{
    const struct nm_node *best = NULL;
    int64_t priority = INT64_MIN;
    uint64_t hash = 0;
    for (const struct nm_node *n = netmap_first(m, netmap_state(m)->peers); n;
         n = netmap_next(m, n)) {
        if (!offered(m, n, s) ||
            !(can_reach(m, n, s) || (s->probe_reachable && s->probe_reachable(n->id))))
            continue;
        int64_t score = netmap_traffic_priority(m, n);
        uint64_t h = netmap_traffic_rank(self->id, n->id);
        if (!best || score > priority ||
            (score == priority && (h > hash || (h == hash && n->id > best->id)))) {
            best = n;
            priority = score;
            hash = h;
        }
    }
    return best;
}

const struct nm_node *exit_node_suggest(const struct netmap *m, const struct exit_suggest *s,
                                        const char **error)
{
    *error = NULL;
    const struct nm_node *self = m ? netmap_self(m) : NULL;
    if (self && netmap_node_has_cap(m, self, "traffic-steering"))
        return steered(m, self, s);
    if (!m || !s->preferred || !netmap_state(m)->derp.off) {
        *error = "no preferred DERP, try again later";
        return NULL;
    }
    const struct nm_node *only = NULL;
    unsigned count = 0;
    for (const struct nm_node *n = netmap_first(m, netmap_state(m)->peers); n;
         n = netmap_next(m, n))
        if (eligible(m, n, s)) {
            only = n;
            count++;
        }
    if (count < 2)
        return only;
    const struct nm_derp *derp = netmap_at(m, netmap_state(m)->derp);
    const struct nm_region *home = derp ? netmap_first(m, derp->regions) : NULL;
    while (home && home->region_id != s->preferred)
        home = netmap_next(m, home);
    if (!home) {
        *error = "no preferred DERP, try again later";
        return NULL;
    }
    int64_t region = choose_region(m, s);
    struct exit_location here = {
        .latitude = coordinate(netmap_string(m, home->latitude), home->latitude.len),
        .longitude = coordinate(netmap_string(m, home->longitude), home->longitude.len)};
    double nearest = DBL_MAX;
    int64_t priority = 0;
    if (!region) {
        for (const struct nm_node *n = netmap_first(m, netmap_state(m)->peers); n;
             n = netmap_next(m, n)) {
            struct exit_location loc;
            if (eligible(m, n, s) && peer_location(m, n, &loc)) {
                double d = distance(&here, &loc);
                if (d < nearest)
                    nearest = d;
            }
        }
        for (const struct nm_node *n = netmap_first(m, netmap_state(m)->peers); n;
             n = netmap_next(m, n)) {
            struct exit_location loc;
            if (eligible(m, n, s) && peer_location(m, n, &loc) &&
                distance(&here, &loc) <= nearest + 100000 && loc.priority > priority)
                priority = loc.priority;
        }
    }
    const struct nm_node *chosen = NULL, *previous = NULL;
    count = 0;
    for (const struct nm_node *n = netmap_first(m, netmap_state(m)->peers); n;
         n = netmap_next(m, n)) {
        if (!eligible(m, n, s))
            continue;
        struct exit_location loc;
        int located = peer_location(m, n, &loc);
        if (region ? n->home_derp != region
                   : nearest != DBL_MAX &&
                    (!located || loc.priority != priority ||
                     distance(&here, &loc) > nearest + 100000))
            continue;
        if (!s->random(++count))
            chosen = n;
        if (!strcmp(netmap_string(m, n->stable_id), s->previous))
            previous = n;
    }
    return previous ? previous : chosen;
}
