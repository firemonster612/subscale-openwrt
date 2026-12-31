/* Configure a connector and feed individual DNS answers to it in unit tests. */
#ifndef SUBSCALE_TEST_APPC_FIXTURE_H
#define SUBSCALE_TEST_APPC_FIXTURE_H
#include "../support/check.h"
#include "base/bytes.h"
#include "base/dnsmsg.h"
#include "base/netaddr.h"
#include "ipn/ipn.h"
#include "ipn/ipn_appc.h"
#include "prefs/ipn_prefs.h"
#include <string.h>
#include <sys/socket.h>

static inline void appc_fixture_enable(void)
{
    static const struct ipn_prefs prefs = {.app_connector.advertise = 1};
    static const ipn_prefs_mask mask = {[IPF_APP_CONNECTOR_ADVERTISE] = 1};
    CHECK(!ipn_edit_prefs(&prefs, mask));
}

static inline void appc_fixture_observe(const char *name, const struct netaddr *ip)
{
    uint8_t response[DNSMSG_QUERY_MAX + 22];
    unsigned type = ip->family == AF_INET ? DNSMSG_TYPE_A : DNSMSG_TYPE_AAAA;
    size_t len = ip->family == AF_INET ? 4 : 16;
    size_t end = dnsmsg_query(response, 0, name, type) - 4;
    put_be16(response + 2, DNSMSG_FLAG_QR);
    put_be16(response + 4, 0);
    put_be16(response + 6, 1);
    put_be16(response + end, (uint16_t)type);
    put_be16(response + end + 2, DNSMSG_CLASS_INET);
    put_be32(response + end + 4, 0);
    put_be16(response + end + 8, (uint16_t)len);
    memcpy(response + end + 10, ip->ip, len);
    ipn_appc_observe(response, end + 10 + len);
}

#endif
