/* tailscale lock log, after cmd/tailscale/cli/tailnet-lock.go (nlDescribeUpdate) and
 * feature/tailnetlock/tslockjsonv1's LogResponse. The updates are the daemon's tka/log,
 * []ipnstate.TailnetLockUpdate as encoding/json writes it; each AUM is decoded from Raw.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/feature.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_lock.h"
#include "cli/cli_out.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include "tka/tka.h"
#include "tka/tka_json.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

enum {
    EXPANDED = 4 * TKA_AUM_MAX, /* an AUM's tslockjsonv1 form, hex-expanded */
    META_TEXT = 4096            /* a key's metadata as %+v prints it */
};

static struct {
    struct tka_aum aum;
    uint8_t raw[TKA_AUM_MAX];
    char expanded[EXPANDED];
} scratch;

/* The AUM of an update from its Raw member into scratch.aum; 0, or cli_fail's 1. */
static int load(struct cli_json_view u)
{
    size_t len = cli_lock_bytes_member(u, "Raw", scratch.raw, sizeof scratch.raw);
    if (!len || tka_aum_load(&scratch.aum, scratch.raw, len))
        return cli_fail("decoding: invalid AUM");
    return 0;
}

/* The update's Hash member, a [32]byte as numbers; 0 when it is not one. */
static int hash_member(struct cli_json_view u, struct tka_hash *out)
{
    size_t at = 0;
    unsigned i = 0;
    struct cli_json_view a = cli_json_present(u, "Hash");
    for (struct cli_json_view v = cli_json_item(a, &at); v.json; v = cli_json_item(a, &at), i++) {
        uint64_t x;
        if (i == 32 || json_parse_u64(v.json, v.len, &x) || x > 255)
            return 0;
        out->b[i] = (uint8_t)x;
    }
    return i == 32;
}

/* fmt's %+v of a map[string]string: map[k:v k2:v2], keys sorted. */
static void meta_text(char out[META_TEXT], struct cli_json_view obj)
{
    static char key[JSON_KEY_MAX], value[META_TEXT];
    size_t at = fmt(out, META_TEXT, "map["), len;
    for (const char *v = json_value_next_key(obj.json, obj.len, NULL, key, sizeof key, &len); v;
         v = json_value_next_key(obj.json, obj.len, key, key, sizeof key, &len)) {
        if (json_value_string(v, len, value, sizeof value))
            value[0] = 0;
        at += fmt(out + at, META_TEXT - at, "%s%s:%s", at > 4 ? " " : "", key, value);
        at = at < META_TEXT ? at : META_TEXT - 1;
    }
    fmt(out + at, META_TEXT - at, "]");
}

/* printKey of a tslockjsonv1.Key. */
static void print_key(struct cli_json_view k, const char *prefix)
{
    static char meta[META_TEXT];
    char kind[32], pub[80];
    cli_json_text(k, "Kind", kind, sizeof kind);
    cli_json_text(k, "Public", pub, sizeof pub);
    cli_lock_out("%sType: %s\n", prefix, kind);
    if (!strcmp(kind, "25519"))
        cli_lock_out("%sKeyID: %s\n", prefix, pub);
    else
        cli_lock_out("%sKeyID: <Error: unknown key kind: %s>\n", prefix, kind);
    struct cli_json_view m = cli_json_present(k, "Meta");
    if (m.json) {
        meta_text(meta, m);
        cli_lock_out("%sMetadata: %s\n", prefix, meta);
    }
}

/* The stanza of a kind with no text of its own: the AUM as tab-indented JSON. */
static int print_json(void)
{
    struct json_w w;
    json_w_init(&w, scratch.expanded, sizeof scratch.expanded);
    tka_aum_json(&w, &scratch.aum);
    if (w.overflow || cli_out_json(w.buf, w.len, "\t", "") < 0)
        return cli_fail("decoding: AUM too large to print");
    cli_out(LIT("\n\n")); /* json.Encoder's newline and the stanza's own */
    return 0;
}

/* A checkpoint's state: its disablement values, then its keys. */
static void print_checkpoint(struct cli_json_view state)
{
    char value[META_TEXT];
    size_t at = 0;
    struct cli_json_view list = cli_json_present(state, "DisablementValues");
    cli_lock_out("Disablement values:\n");
    for (struct cli_json_view e = cli_json_item(list, &at); e.json; e = cli_json_item(list, &at)) {
        if (json_value_string(e.json, e.len, value, sizeof value))
            value[0] = 0;
        cli_lock_out(" - %s\n", value);
    }
    cli_lock_out("Keys:\n");
    list = cli_json_present(state, "Keys");
    at = 0;
    for (struct cli_json_view k = cli_json_item(list, &at); k.json; k = cli_json_item(list, &at))
        print_key(k, "  ");
}

/* The body of nlDescribeUpdate after its header line, from the AUM's tslockjsonv1 form. */
static int print_change(const char *change)
{
    struct json_w w;
    char key_id[80], meta[META_TEXT];
    json_w_init(&w, scratch.expanded, sizeof scratch.expanded);
    tka_aum_json_v1(&w, &scratch.aum);
    struct cli_json_view a = {0};
    if (!w.overflow)
        a = cli_json_present((struct cli_json_view){w.buf, w.len}, "AUM");
    if (!a.json)
        return cli_fail("decoding: AUM too large to print");
    cli_json_text(a, "KeyID", key_id, sizeof key_id);
    if (!strcmp(change, "add-key")) {
        struct cli_json_view key = cli_json_present(a, "Key");
        if (key.json)
            print_key(key, "");
    } else if (!strcmp(change, "remove-key")) {
        cli_lock_out("KeyID: %s\n", key_id);
    } else if (!strcmp(change, "update-key")) {
        cli_lock_out("KeyID: %s\n", key_id);
        struct cli_json_view v = cli_json_present(a, "Votes");
        if (v.json)
            cli_lock_out("Votes: %.*s\n", (int)v.len, v.json);
        v = cli_json_present(a, "Meta");
        if (v.json) {
            meta_text(meta, v);
            cli_lock_out("Metadata: %s\n", meta);
        }
    } else if (!strcmp(change, "checkpoint")) {
        print_checkpoint(cli_json_present(a, "State"));
    } else if (print_json())
        return 1;
    cli_out(LIT("\n")); /* Println after the stanza */
    return 0;
}

/* nlDescribeUpdate and the blank line after it. */
static int print_update(struct cli_json_view u, int color)
{
    char change[32], text[TKA_HASH_TEXT];
    struct tka_hash hash;
    if (load(u))
        return 1;
    cli_json_text(u, "Change", change, sizeof change);
    tka_aum_hash(&scratch.aum, &hash);
    tka_hash_text(text, &hash);
    cli_lock_out("%supdate %s (%s)%s\n", color ? "\x1b[33m" : "", text, change,
                 color ? "\x1b[0m" : "");
    return print_change(change);
}

/* tslockjsonv1.LogResponse, after checking every update decodes to its hash. */
static int print_v1(struct cli_json_view updates)
{
    size_t at = 0;
    struct tka_hash want, got;
    for (struct cli_json_view u = cli_json_item(updates, &at); u.json;
         u = cli_json_item(updates, &at)) {
        if (load(u))
            return 1;
        tka_aum_hash(&scratch.aum, &got);
        if (!hash_member(u, &want) || !tka_hash_equal(&want, &got))
            return cli_fail("incorrect AUM hash");
    }
    struct json_w *w = cli_lock_json_open();
    json_obj(w);
    json_key_str(w, "SchemaVersion", "1");
    json_key(w, "Messages");
    json_arr(w);
    at = 0;
    for (struct cli_json_view u = cli_json_item(updates, &at); u.json;
         u = cli_json_item(updates, &at)) {
        load(u);
        tka_aum_json_v1(w, &scratch.aum);
    }
    json_arr_end(w);
    json_obj_end(w);
    cli_lock_json_close();
    return 0;
}

/* colorableOutput: stdout is a terminal and NO_COLOR is unset. */
static int colorable(void)
{
    if (!UTS_HAS_COLORABLE)
        return 0;
    const char *no = getenv("NO_COLOR");
    return (!no || !*no) && isatty(1);
}

int cli_lock_log(int argc, char **argv)
{
    struct lc_response r;
    struct cli_lock_status st;
    char path[96];
    int64_t version = 0, limit = cli_flag_int("limit", 50);
    enum cli_lock_format format = cli_lock_json(&version);
    size_t at = 0;
    (void)argc;
    (void)argv;
    if (cli_lock_get_status(&st))
        return 1;
    if (!st.enabled)
        return cli_fail("Tailnet Lock is not enabled");
    if (!st.has_head) /* failing closed with no chain */
        return cli_fail("%s", st.fail_closed);
    fmt(path, sizeof path, "/localapi/v0/tka/log?limit=%lld", (long long)limit);
    if (lc_get(path, &r))
        return lc_fix_connect_error(cli_fail("error %s: ", cli_error_text()));
    if (format == CLI_LOCK_JSON && version != 1)
        return cli_fail("unrecognised version: %lld", (long long)version);
    /* An array of updates; anything else lists none. */
    struct cli_json_view updates = *r.body == '[' ? lc_json(&r) : (struct cli_json_view){0};
    if (format == CLI_LOCK_JSON)
        return print_v1(updates);
    int color = colorable();
    for (struct cli_json_view u = cli_json_item(updates, &at); u.json;
         u = cli_json_item(updates, &at))
        if (print_update(u, color))
            return 1;
    return 0;
}
