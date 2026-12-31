/* What the port mapper keeps from UPnP XML: the IGD description and SOAP reply handlers under
 * any sequence of up to 8 element events xml_scan can deliver (any depth up to
 * XML_DEPTH_MAX, any name, captured text of any length below XML_VALUE_MAX), then the
 * description's service sort. The handlers are static, so the proof includes their file;
 * xml_scan itself is proved in tools/cbmc/xml.c, and portmap_url, which a URLBase or
 * controlURL reaches, in tools/cbmc/url.c.
 * cbmc-sources: src/portmap/portmap_upnp.c
 * cbmc-replace: portmap_url:cbmc_portmap_url
 * cbmc-flags: --unwind 9
 */
#include "../cbmc.h"
#include "portmap/portmap_igd.c"
#include "proto/xml.h"
#include <string.h>

/* What tools/cbmc/url.c proves of portmap_url: it reads a NUL-terminated s and writes only
 * *out. */
int cbmc_portmap_url(struct portmap_url *out, const char *s, const struct portmap_url *base)
{
    (void)base;
    __CPROVER_assert(__CPROVER_r_ok(s, strlen(s) + 1), "the URL is a string");
    __CPROVER_havoc_object(out);
    return nondet_bool() ? -1 : 0;
}

/* The events of a document: starts and ends nested as xml_scan nests them, names of at most
 * 24 bytes and captured text NUL-terminated at its length. */
static int events(const struct xml_handler *h, void *ctx)
{
    static char name[24], value[XML_VALUE_MAX];
    unsigned depth = 0;
    int fields[XML_DEPTH_MAX + 1];
    for (int i = 0; i < 8; i++) {
        size_t len = nondet_size_t();
        __CPROVER_havoc_object(name);
        __CPROVER_havoc_object(value);
        if (depth < XML_DEPTH_MAX && nondet_bool()) {
            __CPROVER_assume(len <= sizeof name);
            int field = h->start(ctx, ++depth, name, len);
            if (field < 0)
                return -1;
            fields[depth] = field;
        } else if (depth) {
            __CPROVER_assume(len < sizeof value);
            value[len] = 0;
            int field = fields[depth];
            if (h->end(ctx, depth, field, field ? value : NULL, field ? len : 0))
                return -1;
            depth--;
        }
    }
    return depth ? -1 : 0;
}

/* xml_scan for these handlers: the events above, never reading doc. */
int xml_scan(const char *doc, size_t n, const struct xml_handler *h, void *ctx)
{
    (void)doc;
    (void)n;
    return events(h, ctx);
}

void harness(void)
{
    static struct portmap_device device;
    static struct portmap_url location;
    portmap_igd_root("", 0, &location, &device);
    __CPROVER_assert(device.n <= PORTMAP_SERVICES && device.nlegacy <= device.n,
                     "services fit the device");
    static char out[64];
    size_t cap = nondet_size_t();
    __CPROVER_assume(cap <= sizeof out);
    unsigned action = nondet_unsigned();
    __CPROVER_assume(action >= PORTMAP_STATUS && action <= PORTMAP_DELETE);
    portmap_igd_soap("", 0, action, nondet_bool() ? out : NULL, cap);
}
