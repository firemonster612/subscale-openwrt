/* Tailscale-wide wire types and constants that control, magicsock, the engine and DNS share,
 * after /src/tailscale/tailcfg, net/tsaddr and net/tstun. */
#ifndef SUBSCALE_TAILCFG_H
#define SUBSCALE_TAILCFG_H
#include "base/fmt.h"
#include "base/netaddr.h"
#include <stdint.h>
#include <string.h>

/* tailcfg.CurrentCapabilityVersion of the pinned reference, as a number and as text. */
#define TS_CAP_VERSION_NUM 148
#define TS_CAP_VERSION FMT_TEXT(TS_CAP_VERSION_NUM)

#define TAILCFG_CAP_DATA_PLANE_AUDIT_LOGS "https://tailscale.com/cap/data-plane-audit-logs"
#define TAILCFG_CAP_LINUX_IPTABLES "linux-netfilter?v=iptables"
#define TAILCFG_CAP_LINUX_NFTABLES "linux-netfilter?v=nftables"

/* tstun.DefaultTUNMTU: the largest IP packet the TUN and WireGuard carry. */
#define TAILCFG_MTU 1280
enum {
    TAILCFG_SAFE_WIRE_MTU = TAILCFG_MTU + 80, /* WireGuard's worst-case overhead */
    TAILCFG_MAX_PROBE_MTU = 9000,
    TAILCFG_MTU_PROBE_COUNT = 6
};
extern const uint16_t tailcfg_wire_mtu_probes[TAILCFG_MTU_PROBE_COUNT];

#define TAILCFG_MAX_LOCAL_ADDRS 16

/* tsaddr.TailscaleServiceIP and TailscaleServiceIPv6 (Quad100, MagicDNS), as text and as
 * initializers for network-order byte arrays. */
enum {
    TAILCFG_DRIVE_PORT = 8080
};
#define TAILCFG_SERVICE_IP4_TEXT "100.100.100.100"
#define TAILCFG_SERVICE_IP6_TEXT "fd7a:115c:a1e0::53"
#define TAILCFG_SERVICE_IP4 {100, 100, 100, 100}
#define TAILCFG_SERVICE_IP6 {0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53}

static inline int tailcfg_service_ip(const struct netaddr *addr)
{
    static const uint8_t ip4[] = TAILCFG_SERVICE_IP4, ip6[] = TAILCFG_SERVICE_IP6;
    return (addr->family == AF_INET && !memcmp(addr->ip, ip4, sizeof ip4)) ||
        (addr->family == AF_INET6 && !memcmp(addr->ip, ip6, sizeof ip6));
}

/* tailcfg.Endpoint: one of the node's UDP ip:ports and how it was found. */
enum {
    TAILCFG_MAX_ENDPOINTS = 16
};
enum {
    TAILCFG_ENDPOINT_LOCAL = 1,
    TAILCFG_ENDPOINT_STUN,
    TAILCFG_ENDPOINT_PORTMAPPED,
    TAILCFG_ENDPOINT_STUN4_LOCAL_PORT,
    TAILCFG_ENDPOINT_EXPLICIT_CONF
};
struct tailcfg_endpoint {
    struct netaddr addr;
    uint8_t type;
};
/* Hostinfo.NetInfo as JSON, which magicsock bounds by the regions it measures. */
enum {
    TAILCFG_NETINFO_JSON_MAX = 2048
};
#endif
