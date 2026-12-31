/* Decode the daemon's tka/status (ipnstate.TailnetLockStatus as encoding/json writes it) and
 * the keys, peers and signatures it lists into typed values for the lock commands. */
#include "base/fmt.h"
#include "base/hex.h"
#include "cli/cli.h"
#include "cli/cli_json.h"
#include "cli/cli_lock.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

size_t cli_lock_bytes_member(struct cli_json_view obj, const char *key, uint8_t *out, size_t cap)
{
    size_t len;
    struct cli_json_view v = cli_json_get(obj, key);
    if (!v.json || json_value_base64(v.json, v.len, out, cap, &len))
        return 0;
    return len;
}

/* A key member "<prefix>:<hex>" (key.NLPublic, key.NodePublic) into out; 0, leaving out alone,
 * when absent or not one. */
static int key_member(struct cli_json_view obj, const char *key, uint8_t out[32])
{
    uint8_t k[32];
    char text[80];
    struct cli_json_view v = cli_json_present(obj, key);
    const char *colon = NULL;
    if (v.json && !json_value_string(v.json, v.len, text, sizeof text))
        colon = strchr(text, ':');
    if (!colon || strlen(colon + 1) != 64 || hex_decode(k, colon + 1, 64))
        return 0;
    memcpy(out, k, 32);
    return 1;
}

/* encoding/json's name for the kind of a value it cannot unmarshal. */
static const char *json_kind(char c)
{
    switch (c) {
    case '"':
        return "string";
    case 't':
    case 'f':
        return "bool";
    case '[':
        return "array";
    case '{':
        return "object";
    default:
        return "number";
    }
}

/* Head as the reference's encoding/json (Go 1.27) decodes it into *[32]byte: null leaves it
 * unset, a shorter array is zero-padded, elements past the 32nd are skipped, and any other
 * element or value fails with Go's text. */
static int decode_head(struct cli_json_view v, struct cli_lock_status *st)
{
    static const char fail[] =
        "failed to unmarshal JSON into *ipnstate.TailnetLockStatus: json: cannot unmarshal";
    size_t at = 0;
    if (!v.json || json_value_is_null(v.json, v.len))
        return 0;
    if (*v.json != '[')
        return cli_fail("%s %s into Go struct field .Head of type [32]uint8", fail,
                        json_kind(*v.json));
    struct cli_json_view e = cli_json_item(v, &at);
    for (unsigned i = 0; i < 32 && e.json; i++, e = cli_json_item(v, &at)) {
        uint64_t x = 0;
        if (json_value_is_null(e.json, e.len))
            continue;
        if (json_parse_u64(e.json, e.len, &x) || x > 255) {
            const char *kind = json_kind(*e.json);
            int number = *kind == 'n'; /* Go names a number with its text */
            return cli_fail("%s %s%s%.*s into .Head.%u of type uint8", fail, kind,
                            number ? " " : "", number ? (int)e.len : 0, e.json, i);
        }
        st->head.b[i] = (uint8_t)x;
    }
    st->has_head = 1;
    return 0;
}

int cli_lock_decode_status(struct cli_json_view b, struct cli_lock_status *st)
{
    *st = (struct cli_lock_status){
        .node_key = cli_json_present(b, "NodeKey"),
        .signature = cli_json_container(b, "NodeKeySignature", '{'),
        .trusted = cli_json_container(b, "TrustedKeys", '['),
        .visible = cli_json_container(b, "VisiblePeers", '['),
        .filtered = cli_json_container(b, "FilteredPeers", '['),
        .state_id = cli_json_present(b, "StateID"),
        .enabled = cli_json_true(cli_json_get(b, "Enabled")),
        .node_key_signed = cli_json_true(cli_json_get(b, "NodeKeySigned")),
    };
    key_member(b, "PublicKey", st->pub.b);
    st->has_node = key_member(b, "NodeKey", st->node.b);
    cli_json_text(b, "FailClosed", st->fail_closed, sizeof st->fail_closed);
    return decode_head(cli_json_get(b, "Head"), st);
}

static void nks_bytes(struct cli_json_view sig, const char *key, struct cli_lock_bytes *out)
{
    out->len = cli_lock_bytes_member(sig, key, out->b, sizeof out->b);
}
void cli_lock_decode_nks(struct cli_json_view sig, struct cli_lock_nks *out)
{
    static const char *const names[] = {"invalid", "direct", "rotation", "credential"};
    struct cli_json_view v = cli_json_present(sig, "SigKind");
    uint64_t kind = 0;
    if (v.json)
        json_parse_u64(v.json, v.len, &kind);
    if (kind < sizeof names / sizeof *names)
        fmt(out->kind, sizeof out->kind, "%s", names[kind]);
    else
        fmt(out->kind, sizeof out->kind, "Sig?<%llu>", (unsigned long long)kind);
    nks_bytes(sig, "Pubkey", &out->pubkey);
    nks_bytes(sig, "KeyID", &out->key_id);
    nks_bytes(sig, "WrappingPubkey", &out->wrapping);
    nks_bytes(sig, "Signature", &out->signature);
    out->nested = cli_json_container(sig, "Nested", '{');
}

struct cli_lock_key cli_lock_decode_key(struct cli_json_view key)
{
    struct cli_lock_key k = {.kind = cli_json_present(key, "Kind"),
                             .votes = cli_json_present(key, "Votes"),
                             .meta = cli_json_present(key, "Metadata")};
    key_member(key, "Key", k.pub.b);
    return k;
}

struct cli_lock_peer cli_lock_decode_peer(struct cli_json_view peer)
{
    return (struct cli_lock_peer){.id = cli_json_present(peer, "StableID"),
                                  .name = cli_json_present(peer, "Name"),
                                  .ips = cli_json_present(peer, "TailscaleIPs"),
                                  .node_key = cli_json_present(peer, "NodeKey"),
                                  .signature = cli_json_container(peer, "NodeKeySignature", '{')};
}
