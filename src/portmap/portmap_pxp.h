/* NAT-PMP (RFC 6886) and PCP (RFC 6887) packets, sans-IO: the requests the mapper sends and
 * the replies it reads from the LAN gateway before any authentication. */
#ifndef SUBSCALE_PORTMAP_PXP_H
#define SUBSCALE_PORTMAP_PXP_H
#include "base/netaddr.h"
#include <stddef.h>
#include <stdint.h>
enum {
    PXP_REPLY = 128, /* OR'd into the request's opcode */
    PORTMAP_PMP_OP_ADDRESS = 0,
    PORTMAP_PMP_OP_MAP_UDP = 1,
    PORTMAP_PMP_ADDRESS_REQUEST_LEN = 2,
    PORTMAP_PMP_REPLY_LEN = 12, /* the header, and all of an address reply */
    PORTMAP_PMP_MAP_REQUEST_LEN = 12,
    PORTMAP_PMP_MAP_LEN = 16,
    PORTMAP_PCP_VERSION = 2,
    PORTMAP_PCP_OP_ANNOUNCE = 0,
    PORTMAP_PCP_OP_MAP = 1,
    PORTMAP_PCP_UDP = 17,
    PORTMAP_PCP_HEADER_LEN = 24,
    PORTMAP_PCP_NONCE_LEN = 12,
    PORTMAP_PCP_MAP_LEN = 60
};
/* What a parse found: nothing (too short, or another version), the header alone, or all of
 * the reply its opcode and length promise. */
enum portmap_pxp_parse {
    PXP_INVALID,
    PXP_HEADER,
    PXP_OK
};
struct portmap_pmp_reply {
    uint8_t op;
    uint16_t result;
    uint32_t epoch;
    uint16_t internal_port, external_port; /* a mapping reply */
    uint32_t lifetime;
    uint8_t public_ip[4]; /* an address reply */
};
/* parsePMPResponse: PXP_HEADER when an address or mapping reply has the wrong length. */
enum portmap_pxp_parse portmap_pmp_parse(const uint8_t *b, size_t n, struct portmap_pmp_reply *out);
struct portmap_pcp_reply {
    uint8_t op, result;
    uint32_t lifetime, epoch;
    uint8_t has_nonce; /* from PORTMAP_PCP_HEADER_LEN + PORTMAP_PCP_NONCE_LEN bytes */
    uint8_t nonce[PORTMAP_PCP_NONCE_LEN];
    uint8_t has_map; /* from PORTMAP_PCP_MAP_LEN bytes: the rest of a MAP reply */
    uint8_t protocol;
    uint16_t internal_port, external_port;
    struct netaddr external_ip; /* an IPv4-mapped address is AF_INET */
};
/* parsePCPResponse, then whatever of the MAP opcode's fields the length holds. Never
 * PXP_HEADER: a PCP header is valid or the reply is PXP_INVALID. */
enum portmap_pxp_parse portmap_pcp_parse(const uint8_t *b, size_t n, struct portmap_pcp_reply *out);
/* buildPMPRequestMappingPacket into out[PORTMAP_PMP_MAP_REQUEST_LEN]. */
void portmap_pmp_map_request(uint8_t *out, uint16_t local_port, uint16_t external_port,
                             uint32_t lifetime);
/* pcpAnnounceRequest for our IPv4 address, into out[PORTMAP_PCP_HEADER_LEN]. */
void portmap_pcp_announce(uint8_t *out, const uint8_t self[4]);
struct portmap_pcp_map {
    uint8_t self[4];
    const uint8_t *nonce; /* PORTMAP_PCP_NONCE_LEN bytes */
    uint16_t local_port, external_port;
    uint32_t lifetime;
    uint8_t suggest_ipv4; /* suggest 0.0.0.0 as the external address, else :: */
};
/* buildPCPRequestMappingPacket into out[PORTMAP_PCP_MAP_LEN]. */
void portmap_pcp_map_request(uint8_t *out, const struct portmap_pcp_map *map);
#endif
