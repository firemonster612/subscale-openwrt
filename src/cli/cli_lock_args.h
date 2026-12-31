/* Tailnet Lock command arguments, after cmd/tailscale/cli/tailnet-lock.go: key and
 * disablement values, hex, and key text, parsed with the reference's error texts.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#ifndef SUBSCALE_CLI_LOCK_ARGS_H
#define SUBSCALE_CLI_LOCK_ARGS_H
#include "base/key.h"
#include "tka/tka.h"
#include <stddef.h>
#include <stdint.h>

/* How many keys, and how many disablement values, one command takes, and the longest value. */
enum {
    CLI_LOCK_ARGS_MAX = 64,
    CLI_LOCK_VALUE_MAX = 64
};
/* A disablement value: a secret, or the DisablementKDF of one. */
struct cli_lock_value {
    uint8_t len;
    uint8_t b[CLI_LOCK_VALUE_MAX];
};
struct cli_lock_args {
    struct tka_key keys[CLI_LOCK_ARGS_MAX];
    unsigned nkeys, ndisable;
    struct cli_lock_value disable[CLI_LOCK_ARGS_MAX];
};
/* Which kinds of argument a command takes. */
enum cli_lock_arg_kinds {
    CLI_LOCK_KEYS = 1,
    CLI_LOCK_DISABLEMENTS = 2,
    CLI_LOCK_KEYS_AND_DISABLEMENTS = CLI_LOCK_KEYS | CLI_LOCK_DISABLEMENTS
};
/* parseTLArgs: tka.Keys (key.NLPublic text with an optional ?votes) and disablement values
 * ("disablement:" or "disablement-secret:" and hex) from arguments, as many as the daemon
 * could take. 0, or cli_fail's 1 with the reference's text. */
int cli_lock_parse_args(int argc, char **argv, enum cli_lock_arg_kinds accepts,
                        struct cli_lock_args *out);
/* hex.DecodeString into out[0..cap) and its length into len; 0, or cli_fail's 1 with Go's
 * error text (or our limit's). Every character is checked first, so the decode cannot fail. */
int cli_lock_hex(const char *s, uint8_t *out, size_t cap, size_t *len);
/* key.NodePublic (nodekey:) and key.NLPublic (nlpub: or tlpub:) UnmarshalText; 0, or
 * cli_fail's 1 with Go's error text. */
int cli_lock_parse_node_key(const char *text, struct node_public *out);
int cli_lock_parse_nl_key(const char *text, struct nl_public *out);
#endif
