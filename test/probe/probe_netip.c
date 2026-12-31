/* Canonical netip address, prefix and endpoint spelling. */
#include "base/fmt.h"
#include "base/netaddr.h"
#include "probe.h"
#include <string.h>

enum {
    TEXT_CAP = 512
};

static void text_reply(const char *text, int good)
{
    if (good)
        probe_hex((const uint8_t *)text, strlen(text));
    else
        probe_err("invalid");
}

void probe_netip_addr(const struct probe_req *r)
{
    char input[TEXT_CAP], out[TEXT_CAP];
    struct netaddr addr;
    const char *zone;
    if (!probe_text(r, "hex", input, sizeof input) || netaddr_parse_zone(&addr, input, &zone) ||
        netaddr_format(&addr, out, sizeof out)) {
        probe_err("invalid");
        return;
    }
    size_t len = strlen(out);
    text_reply(out, !zone || fmt(out + len, sizeof out - len, "%%%s", zone) < sizeof out - len);
}

void probe_netip_prefix(const struct probe_req *r)
{
    char input[TEXT_CAP], out[NETADDR_PREFIX_TEXT_MAX];
    struct netprefix prefix;
    text_reply(out,
               probe_text(r, "hex", input, sizeof input) && !prefix_parse(&prefix, input) &&
                   !prefix_format(&prefix, out, sizeof out));
}

void probe_netip_addrport(const struct probe_req *r)
{
    char input[TEXT_CAP], out[TEXT_CAP];
    struct netaddr addr;
    const char *zone;
    size_t len;
    text_reply(out,
               probe_text(r, "hex", input, sizeof input) &&
                   !netaddr_parse_port_zone(&addr, input, &zone, &len) &&
                   netaddr_format_port_zone(&addr, out, sizeof out, zone, len) < sizeof out);
}
