/* tailscale lock init, after cmd/tailscale/cli/tailnet-lock.go (runTailnetLockInit). The
 * disablement secrets are generated here and only their DisablementKDF values reach the
 * daemon, as in the reference, so the KDF's 16 MiB is mapped by this short-lived CLI
 * process and never by tailscaled.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/hex.h"
#include "base/random.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_lock.h"
#include "cli/cli_lock_args.h"
#include "crypto/crypto.h"
#include "proto/json_write.h"
#include "tka/tka.h"
#include "tka/tka_json.h"
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

static struct {
    struct cli_lock_args args;
    uint8_t secrets[CLI_LOCK_ARGS_MAX][32], support[32];
    unsigned nsecrets;
} init;

/* What init generates: count disablement secrets, and one more for support. */
struct init_plan {
    int64_t count;
    bool for_support;
};

/* Prints the keys being trusted and, without --confirm, the command that would confirm them;
 * whether init goes on. */
static bool confirmed(int argc, char **argv, const struct init_plan *plan)
{
    char kind[16], hex[65];
    cli_lock_out("You are initializing tailnet lock with the following trusted signing keys:\n");
    for (unsigned i = 0; i < init.args.nkeys; i++) {
        const struct tka_key *k = &init.args.keys[i];
        hex_encode(hex, k->pub, k->pub_len);
        cli_lock_out(" - tlpub:%s (%s key)\n", hex, tka_key_kind_name(k->kind, kind));
    }
    cli_lock_out("\n");
    if (cli_flag_bool("confirm", 0))
        return true;
    cli_lock_out("%lld disablement secrets will be generated.\n", (long long)plan->count);
    if (plan->for_support)
        cli_lock_out("A disablement secret will be generated and transmitted to Tailscale "
                     "support.\n");
    cli_lock_out("\nIf this is correct, please re-run this command with the --confirm flag:\n");
    cli_lock_out("\t%s lock init --confirm --gen-disablements %lld %s", cli_executable(),
                 (long long)plan->count, plan->for_support ? "--gen-disablement-for-support " : "");
    for (int i = 0; i < argc; i++)
        cli_lock_out("%s%s", i ? " " : "", argv[i]);
    cli_lock_out("\n");
    return false;
}

/* A new secret and its DisablementKDF value appended to the request's values. */
static int add_secret(uint8_t secret[32])
{
    struct cli_lock_args *a = &init.args;
    random_bytes(secret, 32);
    if (a->ndisable == CLI_LOCK_ARGS_MAX)
        return cli_fail("this client's limit of %d disablement values was exceeded",
                        CLI_LOCK_ARGS_MAX);
    struct cli_lock_value *v = &a->disable[a->ndisable];
    if (tka_disablement_kdf(v->b, secret, 32))
        return cli_fail("disablement KDF: cannot map %d bytes", TKA_KDF_MEMORY);
    v->len = 32;
    a->ndisable++;
    return 0;
}

/* localClient.TailnetLockInit's body; ctx is the support disablement secret, or NULL. */
static void write_init(struct json_w *w, const void *ctx)
{
    json_key(w, "Keys");
    cli_lock_keys_json(w, init.args.keys, init.args.nkeys);
    json_key(w, "DisablementValues");
    if (!init.args.ndisable)
        json_null(w);
    else {
        json_arr(w);
        for (unsigned i = 0; i < init.args.ndisable; i++)
            json_base64(w, init.args.disable[i].b, init.args.disable[i].len, JSON_BASE64_STD);
        json_arr_end(w);
    }
    json_key(w, "SupportDisablement");
    cli_lock_bytes_json(w, ctx, 32);
}
static int send_init(const uint8_t *support_secret)
{
    const struct cli_lock_request q = {"tka/init", 200, "error: "};
    struct lc_response r;
    return cli_lock_post(q, write_init, support_secret, &r);
}

static void print_secrets(const struct init_plan *plan)
{
    char hex[65];
    cli_lock_out("%lld disablement secrets have been generated and are printed below. Take note "
                 "of them now, they WILL NOT be shown again.\n",
                 (long long)plan->count);
    for (unsigned i = 0; i < init.nsecrets; i++) {
        hex_encode_upper(hex, init.secrets[i], 32);
        cli_lock_out("\tdisablement-secret:%s\n", hex);
    }
    if (plan->for_support)
        cli_lock_out("A disablement secret for Tailscale support has been generated and "
                     "transmitted to Tailscale.\n");
    cli_lock_out("Initialization complete.\n");
}

/* runTailnetLockInit once the arguments are read; the secrets are wiped by the caller. */
static int run_init(int argc, char **argv)
{
    struct cli_lock_status st;
    const struct init_plan plan = {cli_flag_int("gen-disablements", 1),
                                   cli_flag_bool("gen-disablement-for-support", 0)};
    int found = 0;
    if (cli_lock_get_status(&st))
        return 1;
    if (st.enabled)
        return cli_fail("tailnet lock is already enabled");
    if (cli_lock_parse_args(argc, argv, CLI_LOCK_KEYS_AND_DISABLEMENTS, &init.args))
        return 1;
    for (unsigned i = 0; i < init.args.nkeys && !found; i++)
        found = !memcmp(init.args.keys[i].pub, st.pub.b, sizeof st.pub.b);
    if (!found)
        return cli_fail("the tailnet lock key of the current node must be one of the trusted "
                        "keys during initialization");
    if (!confirmed(argc, argv, &plan))
        return 0;
    for (init.nsecrets = 0; init.nsecrets < plan.count; init.nsecrets++) {
        if (init.nsecrets == CLI_LOCK_ARGS_MAX)
            return cli_fail("this client's limit of %d disablement secrets was exceeded",
                            CLI_LOCK_ARGS_MAX);
        if (add_secret(init.secrets[init.nsecrets]))
            return 1;
    }
    if (plan.for_support && add_secret(init.support))
        return 1;
    if (send_init(plan.for_support ? init.support : NULL))
        return 1;
    print_secrets(&plan);
    return 0;
}

int cli_lock_init(int argc, char **argv)
{
    int rc = run_init(argc, argv);
    crypto_wipe(&init, sizeof init);
    return rc;
}
