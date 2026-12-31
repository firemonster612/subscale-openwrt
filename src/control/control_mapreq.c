/* The MapRequest fields ipn sets: the disco key, health, endpoints and tailnet lock. */
#include "base/feature.h"
#include "base/fmt.h"
#include "base/key.h"
#include "base/netaddr.h"
#include "control/control.h"
#include "control/control_internal.h"
#include "proto/json_write.h"
#include "tailcfg/tailcfg.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* The MapRequest inputs ipn last set, cleared for each new client. */
static struct {
    char disco[KEY_DISCO_TEXT_MAX];
    uint8_t userspace;
    char tka_head[CONTROL_TKA_HEAD_SIZE];
    char warnable_flags[CONTROL_WARNABLE_FLAGS][CONTROL_WARNABLE_FLAG_SIZE];
    uint8_t nwarnable_flags, router_unhealthy;
    struct tailcfg_endpoint endpoints[TAILCFG_MAX_ENDPOINTS];
    size_t nendpoints;
} control_map_inputs;

void control_map_inputs_start(const struct control_opts *o)
{
    memset(&control_map_inputs, 0, sizeof control_map_inputs);
    key_disco_text(control_map_inputs.disco, o->disco_pub);
    control_map_inputs.userspace = (uint8_t)!!o->userspace;
}
/* Endpoints as netip.AddrPort text, then their tailcfg.EndpointType numbers. */
static void write_endpoints(struct json_w *w)
{
    json_key(w, "Endpoints");
    json_arr(w);
    for (size_t i = 0; i < control_map_inputs.nendpoints; i++) {
        const struct netaddr *a = &control_map_inputs.endpoints[i].addr;
        char text[NETADDR_PORT_TEXT_MAX];
        json_str(w, text, netaddr_format_port(a, text, sizeof text));
    }
    json_arr_end(w);
    json_key(w, "EndpointTypes");
    json_arr(w);
    for (size_t i = 0; i < control_map_inputs.nendpoints; i++)
        json_u64(w, control_map_inputs.endpoints[i].type);
    json_arr_end(w);
}
static void write_debug_flags(struct json_w *w)
{
    if (!control_map_inputs.userspace && !control_map_inputs.router_unhealthy &&
        !control_map_inputs.nwarnable_flags)
        return;
    json_key(w, "DebugFlags");
    json_arr(w);
    if (control_map_inputs.userspace)
        json_str(w, "netstack", sizeof "netstack" - 1);
    if (control_map_inputs.router_unhealthy)
        json_str(w, "warn-router-unhealthy", sizeof "warn-router-unhealthy" - 1);
    for (unsigned i = 0; i < control_map_inputs.nwarnable_flags; i++) {
        const char *flag = control_map_inputs.warnable_flags[i];
        json_str(w, flag, strlen(flag));
    }
    json_arr_end(w);
}
void control_write_map_inputs(struct json_w *w)
{
    json_key_str(w, "DiscoKey", control_map_inputs.disco);
    write_debug_flags(w);
    if (control_map_inputs.nendpoints)
        write_endpoints(w);
    if (UTS_HAS_TAILNETLOCK && control_map_inputs.tka_head[0])
        json_key_str(w, "TKAHead", control_map_inputs.tka_head);
}
void control_set_endpoints(const struct tailcfg_endpoint *eps, size_t n)
{
    if (!control_running())
        return;
    if (n > TAILCFG_MAX_ENDPOINTS)
        n = TAILCFG_MAX_ENDPOINTS;
    int same = n == control_map_inputs.nendpoints;
    for (size_t i = 0; same && i < n; i++) {
        const struct tailcfg_endpoint *a = &eps[i], *b = &control_map_inputs.endpoints[i];
        same = a->type == b->type && netaddr_equal(&a->addr, &b->addr);
    }
    if (same)
        return;
    memcpy(control_map_inputs.endpoints, eps, n * sizeof *eps);
    control_map_inputs.nendpoints = n;
    control_inputs_changed();
}
void control_set_tka_head(const char *head)
{
    if (!control_running() || !strcmp(control_map_inputs.tka_head, head))
        return;
    fmt(control_map_inputs.tka_head, sizeof control_map_inputs.tka_head, "%s", head);
    control_inputs_changed();
}

void control_set_health_flags(int router_unhealthy, const char *const *flags, size_t n)
{
    if (!control_running() || n > CONTROL_WARNABLE_FLAGS)
        return;
    const char *sorted[CONTROL_WARNABLE_FLAGS];
    size_t used = 0;
    for (size_t i = 0; i < n; i++) {
        const char *flag = flags[i];
        if (strlen(flag) >= CONTROL_WARNABLE_FLAG_SIZE)
            return;
        size_t at = 0;
        while (at < used && strcmp(sorted[at], flag) < 0)
            at++;
        if (at < used && !strcmp(sorted[at], flag))
            continue;
        for (size_t j = used; j > at; j--)
            sorted[j] = sorted[j - 1];
        sorted[at] = flag;
        used++;
    }
    int same = !!router_unhealthy == control_map_inputs.router_unhealthy &&
        used == control_map_inputs.nwarnable_flags;
    for (size_t i = 0; same && i < used; i++)
        same = !strcmp(control_map_inputs.warnable_flags[i], sorted[i]);
    if (same)
        return;
    for (size_t i = 0; i < used; i++)
        memcpy(control_map_inputs.warnable_flags[i], sorted[i], strlen(sorted[i]) + 1);
    control_map_inputs.nwarnable_flags = (uint8_t)used;
    control_map_inputs.router_unhealthy = !!router_unhealthy;
    control_inputs_changed();
}
#ifndef UTS_OMIT_DEBUG
void control_debug_disco_key(const struct disco_public *key)
{
    if (!control_running())
        return;
    key_disco_text(control_map_inputs.disco, key);
    control_inputs_changed();
}
#endif
