/* The key kinds of Tailscale's types/key package, and tka.AUMHash, one struct each, so that
 * passing a private key for a public one, a disco key for a node key, a hash for a key, or two
 * keys swapped does not compile. Private-key operations need crypto and live in
 * crypto/key_private.h. */
#ifndef SUBSCALE_KEY_H
#define SUBSCALE_KEY_H
#include "base/base64.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/parse.h"
#include <stdint.h>
#include <string.h>

/* key.NodePublic and key.NodePrivate: a node's WireGuard key pair, which also names the
 * node to control, DERP and its peers. */
struct node_public {
    uint8_t b[32];
};
struct node_private {
    uint8_t b[32];
};
/* key.DiscoPublic and key.DiscoPrivate: the pair that seals disco messages, and
 * key.DiscoShared, the box key one side's private and the other's public key make. */
struct disco_public {
    uint8_t b[32];
};
struct disco_private {
    uint8_t b[32];
};
struct disco_shared {
    uint8_t b[32];
};
/* key.MachinePublic and key.MachinePrivate: the pair a machine talks to control with. */
struct machine_public {
    uint8_t b[32];
};
struct machine_private {
    uint8_t b[32];
};
/* key.NLPublic: a tailnet lock key's public half, which is also its KeyID. Its private
 * half, key.NLPrivate, is struct tka_signer in tka/tka_sign.h. */
struct nl_public {
    uint8_t b[32];
};
/* tka.AUMHash: the BLAKE2s-256 of an AUM's encoding, which names it in the chain. Here
 * rather than in tka/ because the netmap carries the head control sends. */
struct tka_hash {
    uint8_t b[32];
};
/* Each kind is exactly its 32 bytes, with byte alignment, so a key field of a wire frame
 * or a byte record may be viewed as its kind where a parser hands it on: KEY_AT. */
#define KEY_IS_ITS_BYTES(kind) \
    _Static_assert(sizeof(kind) == 32 && _Alignof(kind) == 1, #kind " is its 32 bytes")
KEY_IS_ITS_BYTES(struct node_public);
KEY_IS_ITS_BYTES(struct node_private);
KEY_IS_ITS_BYTES(struct disco_public);
KEY_IS_ITS_BYTES(struct disco_private);
KEY_IS_ITS_BYTES(struct disco_shared);
KEY_IS_ITS_BYTES(struct machine_public);
KEY_IS_ITS_BYTES(struct machine_private);
KEY_IS_ITS_BYTES(struct nl_public);
KEY_IS_ITS_BYTES(struct tka_hash);
#undef KEY_IS_ITS_BYTES
/* The 32 key bytes at p, a const uint8_t pointer, as a const pointer to kind. */
#define KEY_AT(kind, p) ((const kind *)(1 ? (p) : (const uint8_t *)0))

static inline int key_node_equal(const struct node_public *a, const struct node_public *b)
{
    return !memcmp(a->b, b->b, sizeof a->b);
}
static inline int key_disco_equal(const struct disco_public *a, const struct disco_public *b)
{
    return !memcmp(a->b, b->b, sizeof a->b);
}
static inline int key_disco_is_zero(const struct disco_public *k)
{
    static const struct disco_public zero;
    return key_disco_equal(k, &zero);
}
/* key.NewSortedPairOfDiscoPublic: a and b in out, the lesser by bytes first. */
static inline void key_disco_sorted_pair(struct disco_public out[2], const struct disco_public *a,
                                         const struct disco_public *b)
{
    int swap = memcmp(a->b, b->b, sizeof a->b) > 0;
    out[swap] = *a;
    out[!swap] = *b;
}
static inline int tka_hash_equal(const struct tka_hash *a, const struct tka_hash *b)
{
    return !memcmp(a->b, b->b, sizeof a->b);
}

/* Buffer bytes, NUL included, for each text form. */
enum {
    KEY_NODE_TEXT_MAX = 73,    /* "nodekey:" and 64 hex digits */
    KEY_DISCO_TEXT_MAX = 74,   /* "discokey:" and 64 hex digits */
    KEY_MACHINE_TEXT_MAX = 70, /* "mkey:" and 64 hex digits */
    KEY_NODE_SHORT_MAX = 9,
    KEY_DISCO_SHORT_MAX = 19
};
/* key.NodePublic's text, and back: 0, or -1 for any other text. */
static inline void key_node_text(char out[KEY_NODE_TEXT_MAX], const struct node_public *k)
{
    fmt_key(out, "nodekey:", k->b);
}
static inline int key_node_parse(struct node_public *k, const char *text)
{
    return parse_key_text(k->b, "nodekey:", text);
}
static inline void key_disco_text(char out[KEY_DISCO_TEXT_MAX], const struct disco_public *k)
{
    fmt_key(out, "discokey:", k->b);
}
static inline void key_machine_text(char out[KEY_MACHINE_TEXT_MAX], const struct machine_public *k)
{
    fmt_key(out, "mkey:", k->b);
}
/* key.NodePublic.ShortString without its brackets: the key's first five base64 digits. */
static inline void key_node_short(char out[KEY_NODE_SHORT_MAX], const struct node_public *k)
{
    base64_encode(out, k->b, 4);
    out[5] = 0;
}
/* key.DiscoPublic.ShortString: "d:" and the key's first eight bytes in hex. */
static inline void key_disco_short(char out[KEY_DISCO_SHORT_MAX], const struct disco_public *k)
{
    out[0] = 'd';
    out[1] = ':';
    hex_encode(out + 2, k->b, 8);
}
#endif
