#define _GNU_SOURCE
/* tailscale lock sign, add, remove and local-disable, after cmd/tailscale/cli/tailnet-lock.go
 * and client/local's TailnetLock calls. remove re-signs, with this node's key, every node
 * signed by a key it removes, as control lists them through tka/affected-sigs.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/ascii.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/hex.h"
#include "base/key.h"
#include "base/lit.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_lock.h"
#include "cli/cli_lock_args.h"
#include "cli/cli_out.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include "tka/tka.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

enum {
    FILE_ARG_MAX = 1024, /* a key read from a file: the longest is an auth key */
    RESIGN_MAX = 1024    /* signatures one removed key may have made */
};
static const char not_trusted[] = "this node is not trusted by Tailnet Lock";
static struct cli_lock_args args; /* the keys add or remove takes */

/* localClient.TailnetLockSign: the node key and the rotation key, nil when wrap is NULL. */
struct sign_body {
    const struct node_public *node;
    const uint8_t *wrap;
    size_t wrap_len;
};
static void write_sign(struct json_w *w, const void *ctx)
{
    const struct sign_body *b = ctx;
    char key[KEY_NODE_TEXT_MAX];
    key_node_text(key, b->node);
    json_key_str(w, "NodeKey", key);
    json_key(w, "RotationPublic");
    cli_lock_bytes_json(w, b->wrap, b->wrap_len);
}
static int sign(const struct node_public *node, const uint8_t *wrap, size_t wrap_len)
{
    const struct cli_lock_request q = {"tka/sign", 200, "error: "};
    const struct sign_body b = {node, wrap, wrap_len};
    struct lc_response r;
    return cli_lock_post(q, write_sign, &b, &r);
}

/* The status members the change commands check: Enabled, then our key. */
static int status(struct nl_public *self, unsigned *trusted)
{
    struct cli_lock_status st;
    size_t cursor = 0;
    if (cli_lock_get_status(&st))
        return 1;
    *self = st.pub;
    for (*trusted = 0; cli_json_next(st.trusted, &cursor, NULL, 0).json;)
        (*trusted)++;
    if (!st.enabled)
        return cli_fail("tailnet lock is not enabled");
    return 0;
}

/* localClient.TailnetLockModify: the first add keys added, or the first remove removed. */
struct modify_body {
    const struct tka_key *keys;
    unsigned add, remove;
};
static void write_modify(struct json_w *w, const void *ctx)
{
    const struct modify_body *b = ctx;
    json_key(w, "AddKeys");
    cli_lock_keys_json(w, b->keys, b->add);
    json_key(w, "RemoveKeys");
    cli_lock_keys_json(w, b->keys, b->remove);
}
static int modify(const struct tka_key *keys, unsigned add, unsigned remove)
{
    const struct cli_lock_request q = {"tka/modify", 204, "error: "};
    const struct modify_body b = {keys, add, remove};
    struct lc_response r;
    return cli_lock_post(q, write_modify, &b, &r);
}

/* A "file:" argument replaced by the trimmed contents of the file, read to its end into buf,
 * as os.ReadFile and strings.TrimSpace. A file that does not fit is refused. */
static int read_arg(char **arg, char buf[FILE_ARG_MAX])
{
    const char *path = *arg + 5;
    size_t n = 0;
    ssize_t got;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return cli_fail("open %s: %s", path, go_errno_text(errno));
    do { /* up to one byte more than fits, to tell a longer file */
        got = read(fd, buf + n, FILE_ARG_MAX - n);
        n += got > 0 ? (size_t)got : 0;
    } while ((got > 0 && n < FILE_ARG_MAX) || (got < 0 && errno == EINTR));
    int e = errno;
    close(fd);
    if (got < 0)
        return cli_fail("read %s: %s", path, go_errno_text(e));
    if (n == FILE_ARG_MAX)
        return cli_fail("read %s: this client's limit of %d bytes was exceeded", path,
                        FILE_ARG_MAX - 1);
    const char *start = buf;
    size_t len = ascii_trim_space(&start, n), skip = (size_t)(start - buf);
    buf[skip + len] = 0;
    *arg = buf + skip;
    return 0;
}

int cli_lock_sign(int argc, char **argv)
{
    static char files[3][FILE_ARG_MAX]; /* the node and rotation keys; any further is unused */
    struct node_public node;
    struct nl_public rotation;
    memset(rotation.b, 0, sizeof rotation.b);
    for (int i = 0; i < argc; i++)
        if (!strncmp(argv[i], LIT("file:")) && read_arg(&argv[i], files[i < 2 ? i : 2]))
            return 1;
    if (argc > 0 && !strncmp(argv[0], LIT("tskey-auth-")))
        return cli_lock_tskey_wrap(argc, argv);
    if (argc == 0 || argc > 2)
        return cli_fail("usage: tailscale lock sign <node-key> [<rotation-key>]");
    if (cli_lock_parse_node_key(argv[0], &node))
        return cli_fail("decoding node-key: %s", cli_error_text());
    if (argc > 1 && cli_lock_parse_nl_key(argv[1], &rotation))
        return cli_fail("decoding rotation-key: %s", cli_error_text());
    if (!sign(&node, rotation.b, sizeof rotation.b))
        return 0;
    if (strstr(cli_error_text(), not_trusted))
        fd_printf(2,
                  "Error: Signing is not available on this device because it does not have "
                  "a trusted tailnet lock key.\n\nTry again on a signing device instead. "
                  "Tailnet admins can see signing devices on the admin panel.\n\n");
    return 1;
}

int cli_lock_add(int argc, char **argv)
{
    struct nl_public self;
    unsigned trusted;
    if (cli_lock_parse_args(argc, argv, CLI_LOCK_KEYS, &args))
        return 1;
    if (!args.nkeys)
        return cli_fail("missing argument, expected one or more tailnet lock keys");
    return status(&self, &trusted) || modify(args.keys, args.nkeys, 0);
}

/* A signature a removed key made, to sign again with ours. */
struct resign {
    struct node_public node;
    uint8_t wrap[32];
    uint8_t wrap_len; /* 0: none */
};

/* The signatures key made, as tka/affected-sigs lists them, into out and their count into
 * count; 0, or cli_fail's 1. */
static int affected(const struct nl_public *key, struct resign *out, int *count)
{
    static uint8_t sig[TKA_NKS_MAX];
    struct lc_response r;
    struct tka_nks_claims c;
    char hex[65];
    size_t cursor = 0, len;
    struct cli_json_view v;
    int n = 0;
    if (lc_post("/localapi/v0/tka/affected-sigs", key->b, sizeof key->b, 200, &r)) {
        hex_encode_upper(hex, key->b, sizeof key->b);
        return cli_fail("affected sigs for key %s: error: %s", hex, cli_error_text());
    }
    while (*r.body == '[' && (v = cli_json_item(lc_json(&r), &cursor)).json) {
        if (json_value_base64(v.json, v.len, sig, sizeof sig, &len) || tka_nks_claims(sig, len, &c))
            return cli_fail("failed decoding signature: invalid signature");
        if (c.pub_len != 34 || memcmp(c.pub, LIT("np")) != 0)
            return cli_fail("failed decoding pubkey for signature: invalid node key");
        if (n == RESIGN_MAX)
            return cli_fail("this client's limit of %d signatures per key was exceeded",
                            RESIGN_MAX);
        out[n] = (struct resign){.wrap_len = c.wrap_len};
        memcpy(out[n].node.b, c.pub + 2, sizeof out[n].node.b);
        memcpy(out[n++].wrap, c.wrap, c.wrap_len);
    }
    *count = n;
    return 0;
}

/* Re-signs every node signed by the keys being removed; 0 or cli_fail's 1. */
static int resign_all(const struct cli_lock_args *a, const struct nl_public *self)
{
    static struct resign sigs[RESIGN_MAX];
    char key[KEY_NODE_TEXT_MAX];
    for (unsigned i = 0; i < a->nkeys; i++)
        if (!memcmp(a->keys[i].pub, self->b, sizeof self->b))
            return cli_fail("cannot remove local trusted signing key while resigning; run "
                            "command on a different node or with --re-sign=false");
    for (unsigned i = 0; i < a->nkeys; i++) {
        int n = 0;
        if (affected(KEY_AT(struct nl_public, a->keys[i].pub), sigs, &n))
            return 1;
        for (int j = 0; j < n; j++) {
            const struct resign *s = &sigs[j];
            if (!sign(&s->node, s->wrap_len ? s->wrap : NULL, s->wrap_len))
                continue;
            key_node_text(key, &s->node);
            return cli_fail("failed to sign %s: %s", key, cli_error_text());
        }
    }
    return 0;
}

int cli_lock_remove(int argc, char **argv)
{
    struct nl_public self;
    unsigned trusted;
    if (cli_lock_parse_args(argc, argv, CLI_LOCK_KEYS, &args))
        return 1;
    if (!args.nkeys)
        return cli_fail("missing argument, expected one or more tailnet lock keys");
    if (status(&self, &trusted))
        return 1;
    if (trusted == 1)
        return cli_fail("cannot remove the last trusted signing key; use 'tailscale lock "
                        "disable' to disable tailnet lock instead, or add another signing key "
                        "before removing one");
    if (cli_flag_bool("re-sign", 1)) {
        if (resign_all(&args, &self))
            return 1;
    } else if (isatty(1)) {
        cli_lock_out("Warning\nRemoval of a signing key(s) without resigning nodes "
                     "(--re-sign=false)\nwill cause any nodes signed by the given key(s) to be "
                     "locked out\nof the Tailscale network. Proceed with caution.\n");
        if (!cli_yes_no("Are you sure you want to remove the signing key(s)?", 1)) {
            cli_lock_out("aborting removal of signing key(s)\n");
            exit(0);
        }
    }
    return modify(args.keys, 0, args.nkeys);
}

int cli_lock_local_disable(int argc, char **argv)
{
    struct lc_response r;
    (void)argc;
    (void)argv;
    if (lc_post("/localapi/v0/tka/force-local-disable", "{}\n", 3, 200, &r))
        return cli_fail("error: %s", cli_error_text());
    return 0;
}
