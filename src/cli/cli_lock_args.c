/* Parse Tailnet Lock command arguments: parseTLArgs, hex.DecodeString and key UnmarshalText,
 * after cmd/tailscale/cli/tailnet-lock.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "cli/cli_lock_args.h"
#include "base/flag_integer.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/key.h"
#include "base/lit.h"
#include "cli/cli.h"
#include "tka/tka.h"
#include <stdint.h>
#include <string.h>

/* %#U of a byte read as a rune, as encoding/hex's InvalidByteError prints it. */
static void rune_text(char out[16], unsigned char c)
{
    int printable = (c >= 0x20 && c < 0x7f) || (c >= 0xa1 && c != 0xad);
    size_t at = fmt(out, 16, "U+%04X", c);
    if (printable && c < 0x80)
        fmt(out + at, 16 - at, " '%c'", c);
    else if (printable)
        fmt(out + at, 16 - at, " '%c%c'", 0xc0 | c >> 6, 0x80 | (c & 0x3f));
}

int cli_lock_hex(const char *s, uint8_t *out, size_t cap, size_t *len)
{
    size_t n = strlen(s), bad = 0;
    char rune[16];
    while (bad < n && hex_digit((unsigned char)s[bad]) >= 0)
        bad++;
    if (bad < n) {
        rune_text(rune, (unsigned char)s[bad]);
        return cli_fail("encoding/hex: invalid byte: %s", rune);
    }
    if (n % 2)
        return cli_fail("encoding/hex: odd length hex string");
    if (n / 2 > cap)
        return cli_fail("this client's limit of %zu bytes was exceeded", cap);
    if (hex_decode(out, s, n))
        return cli_fail("encoding/hex: invalid byte");
    *len = n / 2;
    return 0;
}

/* A key's UnmarshalText: prefix, then 64 hex digits. */
static int parse_key(const char *text, const char *prefix, uint8_t out[32])
{
    size_t n = strlen(prefix);
    if (strncmp(text, prefix, n) != 0)
        return cli_fail("key hex string doesn't have expected type prefix %s", prefix);
    if (strlen(text + n) != 64)
        return cli_fail("key hex has the wrong size, got %zu want 64", strlen(text + n));
    if (hex_decode(out, text + n, 64))
        return cli_fail("invalid hex character in key");
    return 0;
}
int cli_lock_parse_node_key(const char *text, struct node_public *out)
{
    return parse_key(text, "nodekey:", out->b);
}
int cli_lock_parse_nl_key(const char *text, struct nl_public *out)
{
    return parse_key(text, strncmp(text, LIT("nlpub:")) ? "tlpub:" : "nlpub:", out->b);
}

/* One key argument, with its optional ?votes. */
static int parse_key_arg(char *a, int index, struct tka_key *k)
{
    char quoted[512];
    struct nl_public pub;
    char *mark = strchr(a, '?');
    int64_t votes = 1;
    if (mark)
        *mark = 0;
    int bad = cli_lock_parse_nl_key(a, &pub);
    if (mark)
        *mark = '?';
    if (bad)
        return cli_fail("parsing key %d: %s", index, cli_error_text());
    const char *err = mark ? flag_integer_atoi(mark + 1, &votes) : NULL;
    if (err) {
        flag_quote(quoted, sizeof quoted, mark + 1);
        return cli_fail("parsing key %d votes: strconv.Atoi: parsing %s: %s", index, quoted, err);
    }
    *k = (struct tka_key){.votes = (uint64_t)votes, .kind = TKA_KEY_25519, .pub_len = 32};
    memcpy(k->pub, pub.b, sizeof pub.b);
    return 0;
}

int cli_lock_parse_args(int argc, char **argv, enum cli_lock_arg_kinds accepts,
                        struct cli_lock_args *out)
{
    char quoted[512];
    out->nkeys = out->ndisable = 0;
    for (int i = 0; i < argc; i++) {
        char *a = argv[i];
        if ((accepts & CLI_LOCK_DISABLEMENTS) &&
            (!strncmp(a, LIT("disablement:")) || !strncmp(a, LIT("disablement-secret:")))) {
            struct cli_lock_value *v = &out->disable[out->ndisable];
            size_t n = 0;
            if (out->ndisable == CLI_LOCK_ARGS_MAX)
                return cli_fail("parsing disablement %d: this client's limit of %d values was "
                                "exceeded",
                                i + 1, CLI_LOCK_ARGS_MAX);
            if (cli_lock_hex(strchr(a, ':') + 1, v->b, sizeof v->b, &n))
                return cli_fail("parsing disablement %d: %s", i + 1, cli_error_text());
            v->len = (uint8_t)n;
            out->ndisable++;
            continue;
        }
        if (!(accepts & CLI_LOCK_KEYS)) {
            flag_quote(quoted, sizeof quoted, a);
            return cli_fail("parsing argument %d: expected value with \"disablement:\" or "
                            "\"disablement-secret:\" prefix, got %s",
                            i + 1, quoted);
        }
        if (out->nkeys == CLI_LOCK_ARGS_MAX)
            return cli_fail("parsing key %d: this client's limit of %d keys was exceeded", i + 1,
                            CLI_LOCK_ARGS_MAX);
        if (parse_key_arg(a, i + 1, &out->keys[out->nkeys]))
            return 1;
        out->nkeys++;
    }
    return 0;
}
