/* NAT-PMP and PCP reply differential probes, encoded as harness/oracle/fuzz_portmap.go
 * encodes net/portmapper's results. */
#include "base/bytes.h"
#include "base/fmt.h"
#include "base/netaddr.h"
#include "base/parse.h"
#include "portmap/portmap_igd.h"
#include "portmap/portmap_pxp.h"
#include "probe.h"
#include <string.h>
#include <sys/socket.h>

void probe_portmap_pmp_parse(const struct probe_req *r)
{
    size_t n;
    const uint8_t *b = probe_field(r, "hex", &n);
    if (!b) {
        probe_err("invalid");
        return;
    }
    struct portmap_pmp_reply reply;
    enum portmap_pxp_parse parsed = portmap_pmp_parse(b, n, &reply);
    uint8_t out[24] = {(uint8_t)parsed, reply.op};
    put_be16(out + 2, reply.result);
    put_be32(out + 4, reply.epoch);
    put_be16(out + 8, reply.internal_port);
    put_be16(out + 10, reply.external_port);
    put_be32(out + 12, reply.lifetime);
    memcpy(out + 16, reply.public_ip, 4);
    probe_hex(out, parsed == PXP_OK ? 20 : parsed == PXP_HEADER ? 8 : 1);
}

void probe_portmap_pcp_parse(const struct probe_req *r)
{
    size_t n;
    const uint8_t *b = probe_field(r, "hex", &n);
    if (!b) {
        probe_err("invalid");
        return;
    }
    struct portmap_pcp_reply reply;
    if (portmap_pcp_parse(b, n, &reply) != PXP_OK) {
        probe_hex((const uint8_t[]){0}, 1);
        return;
    }
    uint8_t out[48] = {PXP_OK, reply.op, reply.result};
    put_be32(out + 3, reply.lifetime);
    put_be32(out + 7, reply.epoch);
    /* parsePCPMapResponse accepts a whole MAP-sized reply with a success result. */
    if (!reply.has_map || reply.result) {
        probe_hex(out, 12);
        return;
    }
    out[11] = 1;
    out[12] = reply.external_ip.family == AF_INET ? 4 : 6;
    if (reply.external_ip.family == AF_INET) {
        out[23] = out[24] = 255;
        memcpy(out + 25, reply.external_ip.ip, 4);
    } else
        memcpy(out + 13, reply.external_ip.ip, 16);
    put_be16(out + 29, reply.external_port);
    put_be32(out + 31, reply.epoch);
    memcpy(out + 35, reply.nonce, PORTMAP_PCP_NONCE_LEN);
    probe_hex(out, 47);
}

/* Room for a description's names and PORTMAP_SERVICES services with their endpoints. */
static uint8_t out[4096];
static size_t used;

static void put_text(const char *s)
{
    size_t n = strlen(s);
    put_be16(out + used, (uint16_t)n);
    memcpy(out + used + 2, s, n);
    used += 2 + n;
}

void probe_portmap_ssdp(const struct probe_req *r)
{
    size_t n;
    const uint8_t *b = probe_field(r, "hex", &n);
    if (!b) {
        probe_err("invalid");
        return;
    }
    struct portmap_meta m;
    used = 0;
    out[used++] = !portmap_ssdp_parse(b, n, &m);
    if (out[0]) {
        struct portmap_url root;
        out[used++] = !portmap_root_url(&root, m.location);
        put_text(m.location);
        put_text(m.server);
        put_text(m.usn);
    }
    probe_hex(out, used);
}

/* The XML field as the parsers take it: NUL-terminated at doc[n]. */
static char doc[PORTMAP_XML_MAX + 1];

static const char *probe_doc(const struct probe_req *r, size_t *n)
{
    const uint8_t *b = probe_field(r, "hex", n);
    if (!b || *n > PORTMAP_XML_MAX)
        return NULL;
    memcpy(doc, b, *n);
    doc[*n] = 0;
    return doc;
}

void probe_portmap_igd_root(const struct probe_req *r)
{
    static struct portmap_device device;
    char text[384];
    struct portmap_url location;
    size_t n;
    if (!probe_doc(r, &n) || !probe_text(r, "url", text, sizeof text) ||
        portmap_url(&location, text, NULL)) {
        probe_err("invalid");
        return;
    }
    if (portmap_igd_root(doc, n, &location, &device)) {
        probe_hex((const uint8_t[]){0}, 1);
        return;
    }
    used = 0;
    out[used++] = 1;
    put_text(device.friendly);
    put_text(device.manufacturer);
    out[used++] = device.n;
    for (unsigned i = 0; i < device.n; i++) {
        const struct portmap_service *s = &device.services[i];
        fmt(text, sizeof text, "http://%s%s", s->url.host, s->url.path);
        put_text(s->type);
        put_text(text);
    }
    probe_hex(out, used);
}

/* What portmap_upnp.c's on_status, on_ip and on_add take from each reply, as
 * fuzz_portmap_upnp.go's referenceSOAP encodes it. */
void probe_portmap_igd_soap(const struct probe_req *r)
{
    size_t n, kn;
    const uint8_t *kind = probe_field(r, "kind", &kn);
    if (!probe_doc(r, &n) || !kind || kn != 1 || *kind < 1 || *kind > 4) {
        probe_err("invalid");
        return;
    }
    char value[384];
    int rc = portmap_igd_soap(doc, n, *kind == 4 ? PORTMAP_ADD : *kind, value, sizeof value);
    used = 0;
    if (*kind == 1)
        out[used++] = !rc && (!strcmp(value, "Connected") || !strcmp(value, "Up"));
    else if (*kind == 2) {
        struct netaddr a;
        out[used++] = !rc && !netaddr_parse(&a, value);
        if (out[0]) {
            out[used++] = a.family == AF_INET;
            memset(out + used, 0, 16);
            if (a.family == AF_INET) {
                out[used + 10] = out[used + 11] = 255;
                memcpy(out + used + 12, a.ip, 4);
            } else
                memcpy(out + used, a.ip, 16);
            used += 16;
        }
    } else if (rc == 1)
        out[used++] = !strcmp(value, "402") || !strcmp(value, "725") ? 2 : 0;
    else if (rc || *kind == 4)
        out[used++] = !rc;
    else {
        uint64_t port;
        out[used++] = !parse_u64(value, strlen(value), 10, &port) && port && port <= 65535;
        if (out[0]) {
            put_be16(out + used, (uint16_t)port);
            used += 2;
        }
    }
    probe_hex(out, used);
}
