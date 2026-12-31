/* `tailscale debug peer-relay-sessions`: the peer relay server's port and sessions,
 * sorted by VNI. Ported from Tailscale cmd/tailscale/cli/debug-peer-relay.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include <stddef.h>
#include <stdint.h>

/* fmtSessionDirection: a's endpoint and disco, then z's, then what a sent. */
static void direction(struct cli_json_view session, const char *from, const char *to)
{
    struct cli_json_view a = cli_json_get(session, from), z = cli_json_get(session, to);
    char ae[64], ad[40], ze[64], zd[40];
    cli_json_text(a, "Endpoint", ae, sizeof ae);
    cli_json_text(a, "ShortDisco", ad, sizeof ad);
    cli_json_text(z, "Endpoint", ze, sizeof ze);
    cli_json_text(z, "ShortDisco", zd, sizeof zd);
    fd_printf_stdout("  %s(%s) --> %s(%s), Packets: %llu Bytes: %llu\n",
                     *ae ? ae : "<no handshake>", ad, *ze ? ze : "<no handshake>", zd,
                     (unsigned long long)cli_json_u64(a, "PacketsTx"),
                     (unsigned long long)cli_json_u64(a, "BytesTx"));
}
/* The session with the smallest VNI after *after, or {0}; *after becomes its VNI. */
static struct cli_json_view next_session(struct cli_json_view list, uint64_t *after, int *first)
{
    struct cli_json_view best = {0}, s;
    uint64_t best_vni = 0;
    size_t cursor = 0;
    while ((s = cli_json_item(list, &cursor)).json) {
        uint64_t vni = cli_json_u64(s, "VNI");
        if ((*first || vni > *after) && (!best.json || vni < best_vni)) {
            best = s;
            best_vni = vni;
        }
    }
    *first = 0;
    *after = best_vni;
    return best;
}
int cli_debug_peer_relay_sessions(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    struct lc_response r;
    if (lc_get("/localapi/v0/debug-peer-relay-sessions", &r))
        return 1;
    size_t count = 0, cursor = 0;
    if (!cli_json_present(lc_json(&r), "UDPPort").json)
        fd_printf_stdout("Server port: not configured (you can configure the port with 'tailscale "
                         "set --relay-server-port=<PORT>')\n");
    else
        fd_printf_stdout("Server port: %llu\n",
                         (unsigned long long)cli_json_u64(lc_json(&r), "UDPPort"));
    struct cli_json_view list = cli_json_present(lc_json(&r), "Sessions");
    while (cli_json_item(list, &cursor).json)
        count++;
    fd_printf_stdout("Sessions count: %zu\n", count);
    if (!count)
        return 0;
    fd_printf_stdout("\n");
    uint64_t vni = 0;
    int first = 1;
    for (size_t i = 0; i < count; i++) {
        struct cli_json_view s = next_session(list, &vni, &first);
        if (!s.json)
            break;
        fd_printf_stdout("VNI: %llu\n", (unsigned long long)vni);
        direction(s, "Client1", "Client2");
        direction(s, "Client2", "Client1");
    }
    return 0;
}
