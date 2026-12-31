/* The tailcfg.Node members the netmap keeps verbatim as JSON, and their reader. */
#ifndef SUBSCALE_NETMAP_METADATA_H
#define SUBSCALE_NETMAP_METADATA_H
#include "netmap/netmap.h"
#include <stddef.h>

/* The tailcfg.Node members kept verbatim, as JSON, in nm_node.metadata, for LocalAPI and the
 * readers below; the parser drops every member not listed here. */
#define NETMAP_META_KEYS(X) \
    X(KEY_SIGNATURE, "KeySignature") \
    X(MACHINE, "Machine") \
    X(HOSTINFO, "Hostinfo") \
    X(CREATED, "Created") \
    X(CAPABILITIES, "Capabilities") \
    X(DATA_PLANE_AUDIT_LOG_ID, "DataPlaneAuditLogID") \
    X(MASQ4, "SelfNodeV4MasqAddrForThisPeer") \
    X(MASQ6, "SelfNodeV6MasqAddrForThisPeer") \
    X(IS_JAILED, "IsJailed") \
    X(EXIT_NODE_DNS_RESOLVERS, "ExitNodeDNSResolvers") \
    X(STABLE_TAILNET_ID, "StableTailnetID")
enum nm_meta {
#define NM_META_ID(id, name) NM_META_##id,
    NETMAP_META_KEYS(NM_META_ID)
#undef NM_META_ID
    NM_META_COUNT
};
/* The published node's kept member k as a JSON slice, or NULL when it is absent or null. */
const char *netmap_metadata(const struct netmap *m, const struct nm_node *node, enum nm_meta k,
                            size_t *len);
#endif
