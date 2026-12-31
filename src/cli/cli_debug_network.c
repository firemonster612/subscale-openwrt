/* CLI-local via-route arithmetic and bounded asynchronous host resolution.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/bytes.h"
#include "base/flag_integer.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/resolve.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

static const struct netprefix via_range = NETADDR_VIA_RANGE;

int cli_debug_via(int argc, char **argv)
{
    if (argc != 1 && argc != 2)
        return cli_fail("expect either <site-id> <v4-cidr> or <v6-route>");
    struct netprefix p;
    const char *cidr = argv[argc - 1];
    if (prefix_parse(&p, cidr))
        return cli_fail("netip.ParsePrefix(%s): invalid prefix", cidr);
    char text[64];
    if (argc == 1) {
        if (p.family != AF_INET6)
            return cli_fail("with one argument, expect an IPv6 CIDR");
        if (memcmp(p.ip, via_range.ip, via_range.bits / 8) != 0)
            return cli_fail("not a via route");
        if (p.bits < 96)
            return cli_fail("short length, want /96 or more");
        uint32_t site = be32(p.ip + 8);
        memmove(p.ip, p.ip + 12, 4);
        memset(p.ip + 4, 0, 12);
        p.family = AF_INET;
        p.bits -= 96;
        prefix_format(&p, text, sizeof text);
        fd_printf_stdout("site %u (0x%x), %s\n", site, site, text);
        return 0;
    }
    uint64_t site;
    if (flag_integer_parse_u64(argv[0], &site) || site > UINT32_MAX)
        return cli_fail("invalid site-id \"%s\"; must be decimal or hex with 0x prefix", argv[0]);
    if (site > UINT16_MAX)
        return cli_fail("site-id values over 65535 are currently reserved");
    if (p.family != AF_INET)
        return cli_fail("want IPv4 CIDR with a site ID");
    memmove(p.ip + 12, p.ip, 4);
    memcpy(p.ip, via_range.ip, via_range.bits / 8);
    put_be32(p.ip + 8, (uint32_t)site);
    p.family = AF_INET6;
    p.bits += 96;
    prefix_format(&p, text, sizeof text);
    fd_printf_stdout("%s\n", text);
    return 0;
}

struct debug_lookup {
    int done, error;
    const char *network;
};

static void resolved(void *ctx, int error, const struct resolve_result *result)
{
    struct debug_lookup *lookup = ctx;
    lookup->error = error;
    lookup->done = 1;
    if (!error) {
        char text[64];
        for (unsigned i = 0; strcmp(lookup->network, "ip6") != 0 && i < result->n4; i++) {
            netaddr_format(result->v4 + i, text, sizeof text);
            fd_printf_stdout("%s\n", text);
        }
        for (unsigned i = 0; strcmp(lookup->network, "ip4") != 0 && i < result->n6; i++) {
            netaddr_format(result->v6 + i, text, sizeof text);
            fd_printf_stdout("%s\n", text);
        }
    }
    loop_stop();
}

int cli_debug_resolve(int argc, char **argv)
{
    if (argc != 1)
        return cli_fail("usage: tailscale debug resolve <hostname>");
    struct debug_lookup lookup = {.network = cli_flag_str("net", "ip")};
    if (strcmp(lookup.network, "ip") != 0 && strcmp(lookup.network, "ip4") != 0 &&
        strcmp(lookup.network, "ip6") != 0)
        return cli_fail("unknown network %s", lookup.network);
    if (loop_init() || resolve_init(NULL, NULL) || resolve_start(argv[0], resolved, &lookup) ||
        (!lookup.done && loop_run()))
        lookup.error = errno;
    if (!lookup.error)
        return 0;
    return cli_fail("lookup %s: %s", argv[0],
                    lookup.error == ENOENT ? "no such host" : go_errno_text(lookup.error));
}
