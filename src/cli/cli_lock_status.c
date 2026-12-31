/* tailscale lock status, after cmd/tailscale/cli/tailnet-lock.go, the tslockjsonv1 status
 * format and tka.NodeKeySignature.String. The status is the daemon's tka/status:
 * ipnstate.TailnetLockStatus as encoding/json writes it, decoded by cli_lock_get_status.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/base32.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/key.h"
#include "base/lit.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_json.h"
#include "cli/cli_lock.h"
#include "cli/cli_out.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include "tka/tka.h"
#include <stdint.h>
#include <string.h>

enum {
    NAME_TEXT = 256
};

static int nl_is_zero(const struct nl_public *k)
{
    static const struct nl_public zero;
    return !memcmp(k->b, zero.b, sizeof zero.b);
}

/* How many levels a signature nests, counted up to one past the reference decoder's limit. */
static unsigned nks_levels(struct cli_json_view sig)
{
    unsigned levels = 0;
    for (; sig.json && levels <= TKA_NKS_LEVELS; sig = cli_json_container(sig, "Nested", '{'))
        levels++;
    return levels;
}

/* key.NodePublic.UnmarshalBinary(b).ShortString(), or its error. */
static void short_node_key(char out[64], const struct cli_lock_bytes *k)
{
    static const struct node_public zero;
    struct node_public node;
    char text[KEY_NODE_SHORT_MAX];
    if (k->len < 2 || memcmp(k->b, LIT("np")) != 0) {
        fmt(out, 64, "<error: missing/incorrect type prefix np>");
        return;
    }
    if (k->len != 34) {
        fmt(out, 64, "<error: incorrect len for NodePublic (%u != 34)>", (unsigned)k->len);
        return;
    }
    memcpy(node.b, k->b + 2, sizeof node.b);
    if (key_node_equal(&node, &zero)) {
        out[0] = 0;
        return;
    }
    key_node_short(text, &node);
    fmt(out, 64, "[%s]", text);
}

/* key.NLPublicFromEd25519Unsafe(b).CLIString(). */
static void tlpub_text(char out[CLI_LOCK_KEY_TEXT_MAX], const struct cli_lock_bytes *k)
{
    struct nl_public pub = {{0}};
    memcpy(pub.b, k->b, k->len < sizeof pub.b ? k->len : sizeof pub.b);
    cli_lock_key_text(out, &pub);
}

/* One level of NodeKeySignature.String, indented by its depth; the level it wraps, or {0}. */
static struct cli_json_view print_nks_level(struct cli_json_view sig, unsigned depth)
{
    char indent[2 * TKA_NKS_LEVELS + 1], text[CLI_LOCK_KEY_TEXT_MAX];
    struct cli_lock_nks l;
    size_t spaces = 2 * (size_t)depth;
    memset(indent, ' ', spaces);
    indent[spaces] = 0;
    cli_lock_decode_nks(sig, &l);
    cli_lock_out("%sSigKind: %s\n", indent, l.kind);
    if (l.pubkey.len) {
        short_node_key(text, &l.pubkey);
        cli_lock_out("%sPubkey: %s\n", indent, text);
    }
    if (l.key_id.len) {
        tlpub_text(text, &l.key_id);
        cli_lock_out("%sKeyID: %s\n", indent, text);
    }
    if (l.wrapping.len) {
        tlpub_text(text, &l.wrapping);
        cli_lock_out("%sWrappingPubkey: %s\n", indent, text);
    }
    if (l.nested.json)
        cli_lock_out("%sNested:\n", indent);
    return l.nested;
}

/* A string member's text, or "" when it is not a string that fits. */
static void text_of(struct cli_json_view v, char *out, size_t cap)
{
    if (!v.json || json_value_string(v.json, v.len, out, cap))
        out[0] = 0;
}

/* The "Trusted signing keys" lines. */
static void print_trusted(struct cli_json_view trusted, const struct nl_public *self)
{
    size_t at = 0;
    struct cli_json_view e = cli_json_item(trusted, &at);
    if (e.json)
        cli_lock_out("Trusted signing keys:\n");
    for (; e.json; e = cli_json_item(trusted, &at)) {
        struct cli_lock_key k = cli_lock_decode_key(e);
        char text[CLI_LOCK_KEY_TEXT_MAX], purpose[32] = "", id[NAME_TEXT] = "",
                                          note[NAME_TEXT + 32] = "";
        cli_lock_key_text(text, &k.pub);
        if (k.meta.json) {
            cli_json_text(k.meta, "purpose", purpose, sizeof purpose);
            cli_json_text(k.meta, "authkey_stableid", id, sizeof id);
        }
        if (!strcmp(purpose, "pre-auth key"))
            fmt(note, sizeof note, *id ? "(pre-auth key %s)" : "(pre-auth key)", id);
        cli_lock_out("\t%s\t%.*s\t%s%s\n", text, k.votes.json ? (int)k.votes.len : 1,
                     k.votes.json ? k.votes.json : "0",
                     memcmp(k.pub.b, self->b, sizeof self->b) ? "" : "(self)", note);
    }
}

/* The peers Tailnet Lock filtered out, one line each. */
static void print_filtered(struct cli_json_view filtered)
{
    size_t at = 0;
    struct cli_json_view e = cli_json_item(filtered, &at);
    if (e.json)
        cli_lock_out("\nThe following nodes are locked out by tailnet lock and cannot connect "
                     "to other nodes:\n");
    for (; e.json; e = cli_json_item(filtered, &at)) {
        struct cli_lock_peer p = cli_lock_decode_peer(e);
        char name[NAME_TEXT], id[NAME_TEXT], key[80], ip[64];
        const char *comma = "";
        size_t ip_at = 0;
        text_of(p.name, name, sizeof name);
        text_of(p.id, id, sizeof id);
        text_of(p.node_key, key, sizeof key);
        cli_lock_out("\t%s\t", name);
        if (p.ips.json && *p.ips.json != '[')
            p.ips = (struct cli_json_view){0};
        for (struct cli_json_view a = cli_json_item(p.ips, &ip_at); a.json;
             a = cli_json_item(p.ips, &ip_at))
            if (!json_value_string(a.json, a.len, ip, sizeof ip)) {
                cli_lock_out("%s%s", comma, ip);
                comma = ",";
            }
        cli_lock_out("\t%s\t%s\n", id, key);
    }
}

/* printTailnetLockStatus without --json. While Tailnet Lock fails closed
 * the daemon sends the health warning as FailClosed, printed instead of the node's state. */
static void print_text(const struct cli_lock_status *st)
{
    char pub_text[CLI_LOCK_KEY_TEXT_MAX], node_text[KEY_NODE_TEXT_MAX];
    int has_pub = !nl_is_zero(&st->pub);
    cli_lock_key_text(pub_text, &st->pub);
    cli_lock_out(st->enabled ? "Tailnet Lock is ENABLED.\n\n" : "Tailnet Lock is NOT enabled.\n\n");
    if (st->enabled && *st->fail_closed) {
        cli_lock_out("%s\n\n", st->fail_closed);
    } else if (st->enabled && st->has_node && has_pub) {
        if (st->node_key_signed) {
            cli_lock_out("This node is accessible under Tailnet Lock. Node signature:\n");
            if (!st->signature.json)
                cli_out(LIT("\n")); /* Println of an empty String */
            unsigned depth = 0;
            for (struct cli_json_view sig = st->signature; sig.json;)
                sig = print_nks_level(sig, depth++);
        } else {
            key_node_text(node_text, &st->node);
            cli_lock_out("This node is LOCKED OUT by Tailnet Lock, and action is required to "
                         "establish connectivity.\nRun the following command on a node with a "
                         "trusted key:\n\ttailscale lock sign %s %s\n",
                         node_text, pub_text);
        }
        cli_out(LIT("\n"));
    }
    if (has_pub)
        cli_lock_out("This node's tailnet-lock key: %s\n\n", pub_text);
    if (st->enabled) {
        print_trusted(st->trusted, &st->pub);
        print_filtered(st->filtered);
    }
}

/* fmt's %x of b after "tlpub:". */
static void tlpub_hex(char out[8 + 2 * CLI_LOCK_BYTES_MAX], const struct cli_lock_bytes *k)
{
    static const char prefix[] = "tlpub:";
    memcpy(out, prefix, sizeof prefix - 1);
    hex_encode(out + sizeof prefix - 1, k->b, k->len);
}
static void put_tlpub_hex(struct json_w *w, const char *key, const struct cli_lock_bytes *k)
{
    char text[8 + 2 * CLI_LOCK_BYTES_MAX];
    if (!k->len)
        return;
    tlpub_hex(text, k);
    json_key_str(w, key, text);
}

/* tslockjsonv1.NodeKeySignature from a tka.NodeKeySignature. */
static void put_nks(struct json_w *w, struct cli_json_view sig, unsigned depth)
{
    struct cli_lock_nks l;
    cli_lock_decode_nks(sig, &l);
    json_obj(w);
    json_key_str(w, "SigKind", l.kind);
    put_tlpub_hex(w, "PublicKey", &l.pubkey);
    put_tlpub_hex(w, "KeyID", &l.key_id);
    json_key(w, "Signature");
    json_base64(w, l.signature.b, l.signature.len, JSON_BASE64_URL);
    if (l.nested.json && depth + 1 < TKA_NKS_LEVELS) {
        json_key(w, "Nested");
        put_nks(w, l.nested, depth + 1);
    }
    put_tlpub_hex(w, "WrappingPublicKey", &l.wrapping);
    json_obj_end(w);
}

/* A member as the daemon wrote it, already sorted and escaped as encoding/json does, under
 * the name as; fallback when it is absent or null. */
static void put_member(struct json_w *w, const char *as, struct cli_json_view v,
                       const char *fallback)
{
    json_key(w, as);
    json_raw(w, v.json ? v.json : fallback, v.json ? v.len : strlen(fallback));
}

/* tslockjsonv1.Key from an ipnstate.TKAKey. */
static void put_trusted(struct json_w *w, struct cli_json_view e)
{
    struct cli_lock_key k = cli_lock_decode_key(e);
    char kind[32], text[CLI_LOCK_KEY_TEXT_MAX];
    json_obj(w);
    text_of(k.kind, kind, sizeof kind);
    if (*kind)
        json_key_str(w, "Kind", kind);
    put_member(w, "Votes", k.votes, "0");
    cli_lock_key_text(text, &k.pub);
    json_key_str(w, "Public", text);
    if (k.meta.json)
        put_member(w, "Meta", k.meta, "null");
    json_obj_end(w);
}
static void put_trusted_list(struct json_w *w, struct cli_json_view trusted)
{
    size_t at = 0;
    json_key(w, "TrustedKeys");
    json_arr(w);
    for (struct cli_json_view e = cli_json_item(trusted, &at); e.json;
         e = cli_json_item(trusted, &at))
        put_trusted(w, e);
    json_arr_end(w);
}

/* Which peer list: tslockjsonv1 writes a visible peer as a TrustedPeer, with its signature. */
enum peer_list {
    PEERS_VISIBLE,
    PEERS_FILTERED
};
/* tslockjsonv1.Peer or TrustedPeer from an ipnstate.TKAPeer. */
static void put_peer(struct json_w *w, struct cli_json_view e, enum peer_list list)
{
    struct cli_lock_peer p = cli_lock_decode_peer(e);
    json_obj(w);
    put_member(w, "ID", p.id, "\"\"");
    put_member(w, "DNSName", p.name, "\"\"");
    put_member(w, "TailscaleIPs", p.ips, "null");
    put_member(w, "NodeKey", p.node_key, "\"\"");
    if (list == PEERS_VISIBLE && p.signature.json) {
        json_key(w, "NodeKeySignature");
        put_nks(w, p.signature, 0);
    }
    json_obj_end(w);
}
/* VisiblePeers or FilteredPeers in tslockjsonv1's form: always an array. */
static void put_peer_list(struct json_w *w, struct cli_json_view peers, enum peer_list list)
{
    size_t at = 0;
    json_key(w, list == PEERS_VISIBLE ? "VisiblePeers" : "FilteredPeers");
    json_arr(w);
    for (struct cli_json_view e = cli_json_item(peers, &at); e.json; e = cli_json_item(peers, &at))
        put_peer(w, e, list);
    json_arr_end(w);
}

/* tslockjsonv1.StatusResponse. */
static void print_v1(const struct cli_lock_status *st)
{
    struct json_w *w = cli_lock_json_open();
    char text[CLI_LOCK_KEY_TEXT_MAX];
    json_obj(w);
    json_key_str(w, "SchemaVersion", "1");
    json_key_bool(w, "Enabled", st->enabled);
    if (!nl_is_zero(&st->pub)) {
        cli_lock_key_text(text, &st->pub);
        json_key_str(w, "PublicKey", text);
    }
    if (st->node_key.json)
        put_member(w, "NodeKey", st->node_key, "null");
    if (st->enabled) {
        if (st->has_head) {
            char hash[(8 * 32 + 4) / 5 + 1];
            base32_encode(hash, st->head.b, sizeof st->head.b);
            json_key_str(w, "Head", hash);
        }
        json_key_bool(w, "NodeKeySigned", st->node_key_signed);
        if (st->signature.json) {
            json_key(w, "NodeKeySignature");
            put_nks(w, st->signature, 0);
        }
        put_trusted_list(w, st->trusted);
        put_peer_list(w, st->visible, PEERS_VISIBLE);
        put_peer_list(w, st->filtered, PEERS_FILTERED);
        if (st->state_id.json && !(st->state_id.len == 1 && *st->state_id.json == '0')) {
            json_key(w, "State");
            json_raw(w, st->state_id.json, st->state_id.len);
        }
    }
    json_obj_end(w);
    cli_lock_json_close();
}

int cli_lock_print_status(enum cli_lock_format format, int64_t version)
{
    struct cli_lock_status st;
    if (cli_lock_get_status(&st))
        return 1;
    if (format == CLI_LOCK_JSON && version != 1)
        return cli_fail("unrecognised version: %lld", (long long)version);
    if (nks_levels(st.signature) > TKA_NKS_LEVELS)
        return cli_fail("decoding: node key signature nested deeper than %u levels",
                        (unsigned)TKA_NKS_LEVELS);
    if (format == CLI_LOCK_JSON)
        print_v1(&st);
    else
        print_text(&st);
    return 0;
}

int cli_lock_status(int argc, char **argv)
{
    int64_t version = 0;
    enum cli_lock_format format = cli_lock_json(&version);
    (void)argv;
    if (argc)
        return cli_fail("tailscale lock status: unexpected argument");
    return cli_lock_print_status(format, version);
}
