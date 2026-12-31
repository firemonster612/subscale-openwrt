/* Format independent mapper protocol and optional HTTP traces for its subscriber. */
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "portmap/portmap.h"
#include "portmap/portmap_igd.h"
#include "portmap/portmap_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

static void emit(struct portmap_state *p, const char *text, size_t n)
{
    if (!p->diagnostic || !p->diagnostic->log)
        return;
    while (n && !p->stop_pending) {
        size_t k = n > 1024 ? 1024 : n;
        p->tracing = 1;
        p->diagnostic->log(p->diagnostic->ctx, text, k);
        p->tracing = 0;
        text += k;
        n -= k;
    }
}

/* The reference's MappingType for a PORTMAP_* protocol bit. */
static const char *protocol_name(unsigned protocol)
{
    if (protocol == PORTMAP_PMP)
        return "pmp";
    if (protocol == PORTMAP_PCP)
        return "pcp";
    return "upnp";
}

void portmap_trace_probe(struct portmap_state *p, unsigned protocol, uint32_t epoch)
{
    if (!p->diagnostic)
        return;
    char line[256], ip[NETADDR_TEXT_MAX];
    netaddr_format(&p->pmp_ip, ip, sizeof ip);
    size_t n = protocol == PORTMAP_PMP
        ? fmt(line, sizeof line, "portmapper: [v1] Got PMP response; IP: %s, epoch: %u\n", ip,
              epoch)
        : fmt(line, sizeof line, "portmapper: [v1] Got PCP response: epoch: %u\n", epoch);
    emit(p, line, n);
}

static void quoted(struct portmap_state *p, const char *body, size_t n);

void portmap_trace_mapping(struct portmap_state *p)
{
    if (!p->diagnostic)
        return;
    char external[NETADDR_PORT_TEXT_MAX], internal[NETADDR_PORT_TEXT_MAX],
        gateway[NETADDR_PORT_TEXT_MAX], suffix[128], line[768];
    struct netaddr local = p->self, gw = p->gateway;
    local.port = p->local_port;
    gw.port = p->lease.protocol == PORTMAP_UPNP ? 0 : PORTMAP_PXP_PORT;
    netaddr_format_port(&p->lease.external, external, sizeof external);
    netaddr_format_port(&local, internal, sizeof internal);
    if (p->lease.protocol == PORTMAP_UPNP)
        netaddr_format(&gw, gateway, sizeof gateway);
    else
        netaddr_format_port(&gw, gateway, sizeof gateway);
    const char *kind = protocol_name(p->lease.protocol);
    if (p->lease.protocol == PORTMAP_PCP) {
        char nonce[25];
        hex_encode(nonce, p->nonce, sizeof p->nonce);
        fmt(suffix, sizeof suffix, "nonce:%s", nonce);
    } else
        fmt(suffix, sizeof suffix, "epoch:%u", p->epoch);
    long long now = (long long)time(NULL);
    size_t n =
        fmt(line, sizeof line,
            "portmapper: successfully obtained mapping: now=%lld external=%s type=%s "
            "mapping=%sMapping{gw:%s, external:%s, internal:%s, renewAfter:%lld, goodUntil:%lld, ",
            now, external, kind, kind, gateway, external, internal, now + p->lifetime / 2,
            now + p->lifetime);
    emit(p, line, n);
    if (p->lease.protocol == PORTMAP_UPNP) {
        char location[384];
        size_t size = fmt(location, sizeof location, "http://%s%s", p->root.host, p->root.path);
        emit(p, "loc:", 4);
        quoted(p, location, size);
    } else
        emit(p, suffix, strlen(suffix));
    emit(p, "}\n", 2);
}

void portmap_trace_stop(struct portmap_state *p)
{
    if (!p->lease.protocol || !p->diagnostic)
        return;
    char line[64];
    size_t n = fmt(line, sizeof line, "portmapper: releasing %s mapping\n",
                   protocol_name(p->lease.protocol));
    emit(p, line, n);
}

static void quoted(struct portmap_state *p, const char *body, size_t n)
{
    static char text[PORTMAP_XML_MAX + 1], escaped[PORTMAP_XML_MAX * 6 + 3];
    if (n > PORTMAP_XML_MAX)
        return;
    memcpy(text, body, n);
    text[n] = 0;
    size_t size = flag_quote(escaped, sizeof escaped, text);
    emit(p, escaped, size);
}

void portmap_trace_http_request(struct portmap_state *p)
{
    if (!p->diagnostic || !p->diagnostic->log_http || p->action != PORTMAP_ROOT)
        return;
    p->diagnostic_http++;
    char line[512];
    size_t n = fmt(line, sizeof line, "portmapper: request[%llu]: GET \"http://%s%s\" body=",
                   (unsigned long long)p->diagnostic_http, p->root.host, p->root.path);
    emit(p, line, n);
    const char *body = NULL;
    for (size_t i = 0; i + 4 <= p->upnp.tx_len; i++)
        if (!memcmp(p->upnp.tx + i, LIT("\r\n\r\n"))) {
            body = p->upnp.tx + i + 4;
            break;
        }
    quoted(p, body ? body : "", body ? p->upnp.tx_len - (size_t)(body - p->upnp.tx) : 0);
    emit(p, "\n", 1);
}

void portmap_trace_http_response(struct portmap_state *p)
{
    if (!p->diagnostic || !p->diagnostic->log_http || p->action != PORTMAP_ROOT)
        return;
    char line[96];
    size_t n = fmt(line, sizeof line,
                   "portmapper: response[%llu]: %u body=", (unsigned long long)p->diagnostic_http,
                   p->upnp.http.status);
    emit(p, line, n);
    quoted(p, p->upnp.body, p->upnp.body_len);
    emit(p, "\n", 1);
}

void portmap_trace_discovery(struct portmap_state *p, const struct portmap_meta *m,
                             const uint8_t *b, size_t n)
{
    if (!p->diagnostic)
        return;
    char line[1024];
    size_t k =
        fmt(line, sizeof line, "portmapper: [v1] UPnP reply {Location:%s Server:%s USN:%s}, ",
            m->location, m->server, m->usn);
    emit(p, line, k);
    quoted(p, (const char *)b, n);
    emit(p, "\n", 1);
}

/* How the reference chose the UPnP service it reports, from the device count and scores. */
static const char *upnp_select_method(const struct portmap_state *p)
{
    if (p->upnp.device.n == 1)
        return "single";
    if (p->pick.current_score == 3)
        return "ext-public";
    if (p->pick.score >= 2)
        return "ext-private";
    if (p->pick.score == 1)
        return "up";
    return "none";
}

void portmap_trace_upnp(struct portmap_state *p, unsigned event)
{
    if (!p->diagnostic)
        return;
    char line[1536], location[384];
    size_t n = 0;
    fmt(location, sizeof location, "http://%s%s", p->root.host, p->root.path);
    switch (event) {
    case PORTMAP_TRACE_META:
        if (!p->nmeta)
            return;
        emit(p, "portmapper: UPnP meta changed: [", sizeof "portmapper: UPnP meta changed: [" - 1);
        for (unsigned i = 0; i < p->nmeta; i++) {
            const struct portmap_meta *m = &p->upnp.metas[i];
            n = fmt(line, sizeof line, "%s{Location:%s Server:%s USN:%s}", i ? " " : "",
                    m->location, m->server, m->usn);
            emit(p, line, n);
        }
        emit(p, "]\n", 2);
        return;
    case PORTMAP_TRACE_FETCH:
        n = fmt(line, sizeof line, "portmapper: fetching %s\n", p->upnp.metas[p->meta].location);
        break;
    case PORTMAP_TRACE_ROOT:
        emit(p, "portmapper: getUPnPRootDevice: loc=",
             sizeof "portmapper: getUPnPRootDevice: loc=" - 1);
        quoted(p, location, strlen(location));
        emit(p, " err=<nil>\n", 11);
        return;
    case PORTMAP_TRACE_SELECT: {
        const char *type = p->upnp.device.services[p->pick.service].type;
        const char *name = strstr(type, "WANIPConnection") ? "WANIPConnection" : "WANPPPConnection";
        const char *version = strrchr(type, ':');
        n = fmt(line, sizeof line, "portmapper: saw UPnP type %s%s at %s; %s (%s), method=%s\n",
                name, version ? version + 1 : "1", location, p->upnp.device.friendly,
                p->upnp.device.manufacturer, upnp_select_method(p));
        break;
    }
    case PORTMAP_TRACE_IP: {
        char ip[NETADDR_TEXT_MAX];
        netaddr_format(&p->pending, ip, sizeof ip);
        n = fmt(line, sizeof line, "portmapper: client.GetExternalIPAddress: %s, <nil>\n", ip);
        break;
    }
    case PORTMAP_TRACE_ADD:
        n = fmt(line, sizeof line, "portmapper: addAnyPortMapping: %u, err=%%!q(<nil>)\n",
                p->proposed);
        break;
    default:
        return;
    }
    emit(p, line, n);
}
