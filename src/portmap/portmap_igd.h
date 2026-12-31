/* UPnP's wire, sans-IO: the SSDP replies, IGD descriptions and SOAP replies the mapper reads
 * from the LAN before any authentication, and the bounded numeric URLs they carry. */
#ifndef SUBSCALE_PORTMAP_IGD_H
#define SUBSCALE_PORTMAP_IGD_H
#include "base/netaddr.h"
#include "proto/xml.h"
#include <stddef.h>
#include <stdint.h>
/* The UPnP exchanges: the description fetch, then the SOAP actions. */
enum {
    PORTMAP_ROOT,
    PORTMAP_STATUS,
    PORTMAP_IP,
    PORTMAP_ADD,
    PORTMAP_DELETE
};
/* The service type whose add action is AddAnyPortMapping, returning the port it chose. */
#define PORTMAP_WANIP2 "urn:schemas-upnp-org:service:WANIPConnection:2"
#define PORTMAP_SOAP_ADD_ANY "AddAnyPortMapping"
/* SOAP action names indexed by PORTMAP_STATUS..PORTMAP_DELETE; each response element appends "Response". */
extern const char *const portmap_soap_names[PORTMAP_DELETE + 1];
enum {
    PORTMAP_XML_MAX = XML_DOC_MAX, /* an IGD description or SOAP reply, as xml_scan takes it */
    PORTMAP_SERVICES = 8
};
struct portmap_url {
    struct netaddr addr;
    char host[64], path[256];
};
struct portmap_meta {
    char location[384], usn[256], server[128];
};
struct portmap_service {
    char type[80], control[384];
    struct portmap_url url;
};
/* What portmap_igd_root reads from an IGD description: its WAN connection services in
 * preference order, control URLs resolved against base, and the names traced for it. */
struct portmap_device {
    struct portmap_service services[PORTMAP_SERVICES];
    uint8_t n, nlegacy;
    struct portmap_url base;
    char friendly[384], manufacturer[384];
};
/* Strict bounded numeric HTTP URLs. Relative references resolve against base. */
int portmap_url(struct portmap_url *out, const char *s, const struct portmap_url *base);
/* A discovery Location as Go's getUPnPRootDevice fetches it: a portmap_url whose host has an
 * explicit port (netip.ParseAddrPort). Returns 0, or -1 for a root to skip. */
int portmap_root_url(struct portmap_url *out, const char *location);
/* An SSDP reply of n bytes. Like Go, any reply that parses as an HTTP response and mentions
 * ":InternetGatewayDevice:" anywhere is UPnP: 0 with its Location, USN and Server headers in
 * m (each "" when absent), whatever its status or Location. -1 for anything else, or for a
 * header repeated or longer than m holds. */
int portmap_ssdp_parse(const uint8_t *b, size_t n, struct portmap_meta *m);
/* portmap_igd.c, over xml_scan: doc is NUL-terminated at doc[n].
 * Read the description fetched from location into out. Returns 0, or -1 when it is
 * malformed or offers no WAN connection service; a failure can leave out partly filled. */
int portmap_igd_root(const char *doc, size_t n, const struct portmap_url *location,
                     struct portmap_device *out);
/* The reply to SOAP action (PORTMAP_STATUS..PORTMAP_DELETE): 0 with its result in out, 1 for a fault
 * with its errorCode in out, or -1. */
int portmap_igd_soap(const char *doc, size_t n, unsigned action, char *out, size_t cap);
#endif
