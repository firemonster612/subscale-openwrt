/* Parse bounded relay server preferences without starting a relay server. */
#include "base/netaddr.h"
#include "base/parse.h"
#include "cli/cli.h"
#include "cli/cli_prefs.h"
#include "cli/cli_target.h"
#include "prefs/ipn_prefs.h"
#include <stdint.h>
#include <string.h>

static int port(const char *text, uint16_t *out)
{
    uint64_t n;
    if (parse_u64(text, strlen(text), 10, &n))
        return cli_fail(
            "failed to set relay server port: strconv.ParseUint: parsing \"%s\": invalid syntax",
            text);
    if (n > 65535)
        return cli_fail("failed to set relay server port: strconv.ParseUint: parsing \"%s\": value "
                        "out of range",
                        text);
    *out = (uint16_t)n;
    return 0;
}

int cli_pref_relay_port(struct ipn_prefs *p, const char *value)
{
    uint16_t n = 0;
    if (!*value) {
        p->relay_server_port = (struct ipn_relay_port){0};
        return 0;
    }
    if (port(value, &n))
        return 1;
    p->relay_server_port = (struct ipn_relay_port){.value = n, .set = 1};
    return 0;
}

int cli_pref_relay_endpoints(struct ipn_prefs *p, const char *value)
{
    struct netaddr endpoints[IPN_MAX_RELAY_ENDPOINTS];
    size_t count = 0;
    while (*value) {
        char text[80];
        size_t n = strcspn(value, ",");
        if (n >= sizeof text)
            return cli_fail("failed to set relay server static endpoints: value too long");
        memcpy(text, value, n);
        text[n] = 0;
        struct netaddr a;
        if (netaddr_parse_port(&a, text))
            return cli_fail(
                "failed to set relay server static endpoints: \"%s\" is not a valid IP:port", text);
        size_t i = 0;
        while (i < count && cli_netaddr_compare(&endpoints[i], &a) < 0)
            i++;
        if (i == count || cli_netaddr_compare(&endpoints[i], &a)) {
            if (count == sizeof endpoints / sizeof *endpoints)
                return cli_fail("too many relay server static endpoints");
            memmove(endpoints + i + 1, endpoints + i, (count - i) * sizeof a);
            endpoints[i] = a;
            count++;
        }
        value += n;
        if (*value)
            value++;
    }
    struct ipn_prefs_list list;
    ipn_prefs_list_start(&list, p, IPF_RELAY_SERVER_STATIC_ENDPOINTS);
    for (size_t i = 0; i < count; i++) {
        char text[64];
        size_t n = netaddr_format_port(&endpoints[i], text, sizeof text);
        ipn_prefs_list_add(&list, text, n);
    }
    if (ipn_prefs_list_finish(&list))
        return cli_fail("too many relay server static endpoints");
    return 0;
}
