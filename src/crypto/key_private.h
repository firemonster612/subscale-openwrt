/* What a private key of base/key.h's kinds makes: its public half and, for disco, the box key
 * it shares with a peer's public key; and constant-time comparison of private keys. */
#ifndef SUBSCALE_KEY_PRIVATE_H
#define SUBSCALE_KEY_PRIVATE_H
#include "base/key.h"
#include "crypto/crypto.h"

static inline void key_node_public(struct node_public *pub, const struct node_private *priv)
{
    crypto_x25519_base(pub->b, priv->b);
}
static inline void key_machine_public(struct machine_public *pub,
                                      const struct machine_private *priv)
{
    crypto_x25519_base(pub->b, priv->b);
}
static inline void key_disco_public(struct disco_public *pub, const struct disco_private *priv)
{
    crypto_x25519_base(pub->b, priv->b);
}
/* key.DiscoPrivate.Shared: 0, or -1 for a low-order peer key. */
static inline int key_disco_shared(struct disco_shared *out, const struct disco_private *priv,
                                   const struct disco_public *peer)
{
    return crypto_box_beforenm(out->b, peer->b, priv->b);
}
static inline int key_node_private_equal(const struct node_private *a, const struct node_private *b)
{
    return crypto_equal(a->b, b->b, sizeof a->b);
}
#endif
