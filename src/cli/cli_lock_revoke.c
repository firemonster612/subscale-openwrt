/* tailscale lock revoke-keys, after cmd/tailscale/cli/tailnet-lock.go: without --cosign or
 * --finish it asks the daemon for a recovery AUM revoking the given keys; with them it
 * co-signs the AUM given in hex, submits it, or both (the submission sends the AUM as given).
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/hex.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_lock.h"
#include "cli/cli_lock_args.h"
#include "cli/cli_out.h"
#include "proto/json_write.h"
#include "tka/tka.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static void out(const char *s)
{
    cli_out(s, strlen(s));
}

/* stdout: "\t<argv[0]> lock revoke-keys --<flag> ", every byte of the AUM as %X prints it,
 * then after. The hex is written a chunk at a time: a reply has no bound below the CLI's. */
static void print_command(const char *flag, const uint8_t *aum, size_t n, const char *after)
{
    enum {
        CHUNK = 128
    };
    char line[64 + 256], hex[2 * CHUNK + 1];
    fmt(line, sizeof line, "\t%s lock revoke-keys --%s ", cli_executable(), flag);
    out(line);
    for (size_t i = 0; i < n; i += CHUNK) {
        size_t k = n - i < CHUNK ? n - i : CHUNK;
        hex_encode_upper(hex, aum + i, k);
        cli_out(hex, 2 * k);
    }
    out(after);
}

/* --fork-from: an AUM hash in hex (as lock log prints it) or base32; 0 or cli_fail's 1. */
static int fork_from(struct tka_hash *out)
{
    const char *s = cli_flag_str("fork-from", "");
    char err[TKA_ERR_MAX];
    size_t n = strlen(s), len = 0;
    *out = (struct tka_hash){{0}};
    if (!n)
        return 0;
    if (n == 64)
        return cli_lock_hex(s, out->b, sizeof out->b, &len)
            ? cli_fail("invalid fork-from hash: %s", cli_error_text())
            : 0;
    return tka_hash_unmarshal(out, s, n, err) ? cli_fail("invalid fork-from hash: %s", err) : 0;
}

/* localClient.TailnetLockGenerateRecoveryAUM: the keys to revoke and the AUM to fork from. */
struct generate_body {
    const struct cli_lock_args *args;
    const char *fork_from;
};
static void write_generate(struct json_w *w, const void *ctx)
{
    const struct generate_body *b = ctx;
    json_key(w, "Keys");
    json_arr(w);
    for (unsigned i = 0; i < b->args->nkeys; i++)
        json_base64(w, b->args->keys[i].pub, b->args->keys[i].pub_len, JSON_BASE64_STD);
    json_arr_end(w);
    json_key_str(w, "ForkFrom", b->fork_from);
}

static int generate(int argc, char **argv)
{
    const struct cli_lock_request q = {
        "tka/generate-recovery-aum", 200,
        "generation of recovery AUM failed: sending generate-recovery-aum: "};
    static struct cli_lock_args args;
    struct tka_hash fork;
    char hash[TKA_HASH_TEXT];
    struct lc_response r;
    if (cli_lock_parse_args(argc, argv, CLI_LOCK_KEYS, &args))
        return 1;
    if (!args.nkeys)
        return cli_fail("missing argument, expected one or more tailnet lock keys");
    if (fork_from(&fork))
        return 1;
    const struct generate_body b = {&args, hash};
    tka_hash_text(hash, &fork);
    if (cli_lock_post(q, write_generate, &b, &r))
        return 1;
    out("Run the following command on another machine with a trusted tailnet lock key:\n");
    print_command("cosign", (const uint8_t *)r.body, r.len, "\n");
    return 0;
}

static int cosign(const struct tka_aum *a)
{
    struct lc_response r;
    if (lc_post("/localapi/v0/tka/cosign-recovery-aum", a->raw, a->len, 200, &r))
        return cli_fail("co-signing recovery AUM failed: sending cosign-recovery-aum: %s",
                        cli_error_text());
    const uint8_t *signed_aum = (const uint8_t *)r.body;
    out("Co-signing completed successfully.\n\nTo accumulate an additional signature, run the "
        "following command on another machine with a trusted tailnet lock key:\n");
    print_command("cosign", signed_aum, r.len,
                  "\n\nAlternatively if you are done with co-signing, complete recovery by "
                  "running the following command:\n");
    print_command("finish", signed_aum, r.len, "\n");
    return 0;
}

int cli_lock_revoke_keys(int argc, char **argv)
{
    static struct tka_aum aum;
    static uint8_t raw[TKA_AUM_MAX];
    size_t n = 0;
    int cosigning = cli_flag_bool("cosign", 0), finish = cli_flag_bool("finish", 0);
    struct lc_response r;
    if (!cosigning && !finish)
        return generate(argc, argv);
    if (!argc) /* the reference indexes args[0] and panics */
        return cli_fail("missing argument, expected a recovery AUM in hex");
    if (cli_lock_hex(argv[0], raw, sizeof raw, &n))
        return cli_fail("parsing hex: %s", cli_error_text());
    if (tka_aum_load(&aum, raw, n))
        return cli_fail("decoding recovery AUM: the AUM does not decode");
    if (cosigning && cosign(&aum))
        return 1;
    if (!finish)
        return 0;
    if (lc_post("/localapi/v0/tka/submit-recovery-aum", aum.raw, aum.len, 200, &r))
        return cli_fail("submitting recovery AUM failed: sending cosign-recovery-aum: %s",
                        cli_error_text());
    cli_lock_out("Recovery completed.\n");
    return 0;
}
