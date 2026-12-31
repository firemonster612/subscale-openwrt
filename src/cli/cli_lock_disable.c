/* tailscale lock disable and lock disablement-kdf, after cmd/tailscale/cli/tailnet-lock.go.
 * disable posts the raw secret to tka/disable, where the daemon checks it in a child process
 * before control turns lock off. disablement-kdf computes the value here, as the reference
 * CLI does, mapping the KDF's 16 MiB for the call.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/hex.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_http.h"
#include "cli/cli_lock.h"
#include "cli/cli_lock_args.h"
#include "crypto/crypto.h"
#include "tka/tka.h"
#include <stddef.h>
#include <stdint.h>

int cli_lock_disable(int argc, char **argv)
{
    static struct cli_lock_args args;
    struct lc_response r;
    int rc;
    if (cli_lock_parse_args(argc, argv, CLI_LOCK_DISABLEMENTS, &args))
        rc = 1; /* an argument after the secret may fail once it is decoded */
    else if (args.ndisable != 1)
        rc = cli_fail("usage: tailscale lock disable <disablement-secret>");
    else if (lc_post("/localapi/v0/tka/disable", args.disable[0].b, args.disable[0].len, 200, &r))
        rc = cli_fail("error: %s", cli_error_text());
    else
        rc = 0;
    crypto_wipe(args.disable, sizeof args.disable);
    return rc;
}

int cli_lock_disablement_kdf(int argc, char **argv)
{
    uint8_t secret[CLI_LOCK_VALUE_MAX], value[32];
    char hex[65];
    size_t n = 0;
    if (argc != 1)
        return cli_fail("usage: tailscale lock disablement-kdf <hex-encoded-disablement-secret>");
    if (cli_lock_hex(argv[0], secret, sizeof secret, &n))
        return 1;
    int rc = tka_disablement_kdf(value, secret, n);
    crypto_wipe(secret, sizeof secret);
    if (rc)
        return cli_fail("disablement KDF: cannot map %d bytes", TKA_KDF_MEMORY);
    hex_encode(hex, value, 32);
    cli_lock_out("disablement:%s\n", hex);
    return 0;
}
