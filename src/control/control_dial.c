/* Shared control transport setup. Protocol behavior ported from Tailscale control/controlhttp.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "control/control_dial.h"
#include "base/byte_sink.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/key.h"
#include "base/netaddr.h"
#include "base/random.h"
#include "base/resolve.h"
#include "crypto/crypto.h"
#include "crypto/x509.h"
#include "proto/ctrlconn.h"
#include "proto/tls.h"
#include "tailcfg/tailcfg.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

void control_dial_authority(char *out, size_t cap, const char *host, uint16_t port)
{
    fmt(out, cap, strchr(host, ':') ? "[%s]:%u" : "%s:%u", host, (unsigned)port);
}
struct netaddr control_dial_address(const struct resolve_result *r, unsigned index, uint16_t port)
{
    unsigned pairs = r->n4 < r->n6 ? r->n4 : r->n6;
    struct netaddr addr;
    if (index / 2 < pairs)
        addr = index % 2 ? r->v4[index / 2] : r->v6[index / 2];
    else
        addr = r->n4 > r->n6 ? r->v4[index - pairs] : r->v6[index - pairs];
    addr.port = port;
    return addr;
}
void control_dial_connect_error(char *out, size_t cap, const struct netaddr *addr, int error,
                                const char *prefix)
{
    char ip[NETADDR_PORT_TEXT_MAX];
    netaddr_format_port(addr, ip, sizeof ip);
    fmt(out, cap, "%sdial tcp %s: connect: %s", prefix, ip, go_errno_text(error));
}
struct tls_options control_key_tls(const char *host)
{
    static const uint8_t alpn[] = "\x02h2\x08http/1.1";
    return tls_https_options(host, alpn, sizeof alpn - 1);
}
struct tls_options control_noise_tls(const char *host)
{
    struct tls_options opts = tls_https_options(host, NULL, 0);
    opts.verify.mode = X509_INNER_PROTOCOL_AUTHENTICATES;
    return opts;
}
int control_dial_upgrade(struct ctrlconn *c, const char *authority,
                         const struct machine_private *machine, const struct machine_public *server,
                         byte_sink_fn *write, void *ctx)
{
    struct machine_private ephemeral;
    random_bytes(ephemeral.b, sizeof ephemeral.b);
    const struct ctrlconn_keys keys = {
        .machine = machine, .ephemeral = &ephemeral, .server = server};
    int rc = ctrlconn_start(c, authority, &keys, TS_CAP_VERSION_NUM, write, ctx);
    crypto_wipe(&ephemeral, sizeof ephemeral);
    return rc;
}
