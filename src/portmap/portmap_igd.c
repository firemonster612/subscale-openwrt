/* What the port mapper reads from an Internet Gateway Device's XML: the WAN connection
 * services its description offers, and the result or fault code of a SOAP reply.
 * Selection follows Tailscale net/portmapper (upnp.go) over goupnp's decoding.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "portmap/portmap_igd.h"
#include "proto/xml.h"
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

static bool name_is(const char *name, size_t len, const char *want)
{
    return len == strlen(want) && !memcmp(name, want, len);
}

/* A service type's preference, lowest first; PREFERENCES for one the mapper cannot use. */
enum {
    FIRST_LEGACY = 3,
    PREFERENCES = 5
};
static unsigned preference(const char *type)
{
    static const char *const types[PREFERENCES] = {
        PORTMAP_WANIP2, "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
        "urn:dslforum-org:service:WANPPPConnection:1",
        "urn:dslforum-org:service:WANIPConnection:1"};
    for (unsigned i = 0; i < PREFERENCES; i++)
        if (!strcmp(type, types[i]))
            return i;
    return PREFERENCES;
}

/* The description's fields the mapper captures. */
enum root_field {
    SERVICE_TYPE = 1,
    CONTROL_URL,
    URL_BASE,
    FRIENDLY_NAME,
    MANUFACTURER
};
struct root_scan {
    struct portmap_device *out;
    unsigned service_depth; /* of the open <service>, or 0 */
    unsigned seen_type, seen_control, seen_base;
    struct portmap_service service;
};

static int root_start(void *ctx, unsigned depth, const char *name, size_t len)
{
    struct root_scan *s = ctx;
    if (depth == 1 && !name_is(name, len, "root"))
        return -1;
    if (name_is(name, len, "service")) {
        if (s->service_depth)
            return -1;
        s->service_depth = depth;
        s->seen_type = s->seen_control = 0;
        memset(&s->service, 0, sizeof s->service);
    }
    bool in_service = s->service_depth && depth == s->service_depth + 1;
    if (in_service && name_is(name, len, "serviceType"))
        return SERVICE_TYPE;
    if (in_service && name_is(name, len, "controlURL"))
        return CONTROL_URL;
    if (depth == 3 && name_is(name, len, "friendlyName"))
        return FRIENDLY_NAME;
    if (depth == 3 && name_is(name, len, "manufacturer"))
        return MANUFACTURER;
    if (depth == 2 && name_is(name, len, "URLBase"))
        return URL_BASE;
    return 0;
}

/* Copy a captured value of n bytes into field[cap], once per service. */
static int capture(char *field, size_t cap, unsigned *seen, const char *v, size_t n)
{
    if ((*seen)++ || n >= cap)
        return -1;
    memcpy(field, v, n + 1);
    return 0;
}

static int root_end(void *ctx, unsigned depth, int field, const char *v, size_t n)
{
    struct root_scan *s = ctx;
    struct portmap_device *out = s->out;
    if (field == SERVICE_TYPE &&
        capture(s->service.type, sizeof s->service.type, &s->seen_type, v, n))
        return -1;
    if (field == CONTROL_URL &&
        capture(s->service.control, sizeof s->service.control, &s->seen_control, v, n))
        return -1;
    if (field == URL_BASE && (s->seen_base++ || (*v && portmap_url(&out->base, v, NULL))))
        return -1;
    if (field == FRIENDLY_NAME || field == MANUFACTURER) /* both hold a whole value */
        memcpy(field == FRIENDLY_NAME ? out->friendly : out->manufacturer, v, n + 1);
    if (s->service_depth != depth)
        return 0;
    s->service_depth = 0;
    if (preference(s->service.type) == PREFERENCES)
        return 0;
    if (!s->seen_control || !*s->service.control || out->n == PORTMAP_SERVICES)
        return -1;
    out->services[out->n++] = s->service;
    return 0;
}

int portmap_igd_root(const char *doc, size_t n, const struct portmap_url *location,
                     struct portmap_device *out)
{
    static const struct xml_handler handler = {root_start, root_end};
    out->n = out->nlegacy = 0;
    out->base = *location;
    out->friendly[0] = out->manufacturer[0] = 0;
    struct root_scan scan = {.out = out};
    if (xml_scan(doc, n, &handler, &scan))
        return -1;
    for (unsigned i = 0; i < out->n; i++) {
        struct portmap_service *services = out->services;
        if (portmap_url(&services[i].url, services[i].control, &out->base))
            return -1;
        struct portmap_service next = services[i];
        unsigned rank = preference(next.type);
        out->nlegacy += rank >= FIRST_LEGACY;
        unsigned j = i;
        while (j && preference(services[j - 1].type) > rank) {
            services[j] = services[j - 1];
            j--;
        }
        services[j] = next;
    }
    return out->n ? 0 : -1;
}

struct soap_scan {
    unsigned action;
    char *out;
    size_t cap;
    unsigned bodies, results, seen_result;
    bool in_body, fault;
    /* Where a fault's errorCode may be, as goupnp's getUPnPErrorCode reads it: 1 inside
     * Fault>detail before its first element, 2 inside that element when it is UPnPError. */
    uint8_t error_path;
};

/* The reply element of action's response, or of AddAnyPortMapping's for an add. */
static bool response(const char *name, size_t len, unsigned action)
{
    static const char suffix[] = "Response";
    if (len <= sizeof suffix - 1)
        return false;
    len -= sizeof suffix - 1;
    if (memcmp(name + len, suffix, sizeof suffix - 1) != 0)
        return false;
    return name_is(name, len, portmap_soap_names[action]) ||
        (action == PORTMAP_ADD && name_is(name, len, PORTMAP_SOAP_ADD_ANY));
}

/* The out argument each action's reply carries. */
static bool result(const char *name, size_t len, unsigned action)
{
    return (action == PORTMAP_IP && name_is(name, len, "NewExternalIPAddress")) ||
        (action == PORTMAP_STATUS && name_is(name, len, "NewConnectionStatus")) ||
        (action == PORTMAP_ADD && name_is(name, len, "NewReservedPort"));
}

static int soap_start(void *ctx, unsigned depth, const char *name, size_t len)
{
    struct soap_scan *s = ctx;
    if (depth == 1 && !name_is(name, len, "Envelope"))
        return -1;
    if (depth == 2) {
        s->in_body = name_is(name, len, "Body");
        if (s->in_body && s->bodies++)
            return -1;
    }
    if (depth == 3 && s->bodies && s->in_body) {
        if (s->results++)
            return -1;
        if (name_is(name, len, "Fault"))
            s->fault = true;
        else if (!response(name, len, s->action))
            return -1;
    }
    if (depth == 4 && s->bodies && s->results && result(name, len, s->action))
        return 1;
    if (depth == 4)
        s->error_path = s->fault && name_is(name, len, "detail");
    else if (depth == 5)
        s->error_path = s->error_path == 1 && name_is(name, len, "UPnPError") ? 2 : 0;
    return depth == 6 && s->error_path == 2 && name_is(name, len, "errorCode");
}

static int soap_end(void *ctx, unsigned depth, int field, const char *v, size_t n)
{
    struct soap_scan *s = ctx;
    (void)depth;
    if (!field)
        return 0;
    if (s->seen_result++ || n >= s->cap || !s->out)
        return -1;
    memcpy(s->out, v, n + 1);
    return 0;
}

int portmap_igd_soap(const char *doc, size_t n, unsigned action, char *out, size_t cap)
{
    static const struct xml_handler handler = {soap_start, soap_end};
    if (out && cap)
        *out = 0;
    struct soap_scan scan = {.action = action, .out = out, .cap = cap};
    if (xml_scan(doc, n, &handler, &scan) || !scan.bodies || !scan.results)
        return -1;
    if (scan.fault)
        return scan.seen_result ? 1 : -1;
    return 0;
}
