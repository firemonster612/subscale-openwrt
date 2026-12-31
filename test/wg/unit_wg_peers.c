/* WireGuard peer table: the public-key index through add, remove, re-add and a full table. */
#include "../support/check.h"
#include "base/bytes.h"
#include "base/fmt.h"
#include "crypto/crypto.h"
#include "wg/wg.h"
#include <string.h>

/* More peers than hash chains, so chains hold several keys and removals unlink
 * from their middle. */
#define PEERS 300
static struct wg w;
static struct wg_peer peers[PEERS];
static struct node_public keys[PEERS + 1];

static void check_all(int removed_even)
{
    for (unsigned i = 0; i < PEERS; i++) {
        struct wg_peer *p = wg_lookup(&w, &keys[i]);
        if (removed_even && i % 2 == 0)
            CHECK(!p);
        else
            CHECK(p && p->used && key_node_equal(&p->public_key, &keys[i]));
    }
    CHECK(!wg_lookup(&w, &keys[PEERS]));
}
int main(void)
{
    static const struct wg_cb cb;
    struct node_private priv = {{1}};
    wg_init(&w, &priv, peers, PEERS, &cb, NULL);
    for (unsigned i = 0; i <= PEERS; i++) {
        memset(&priv, 0, sizeof priv);
        put_le32(priv.b, 8 * (i + 1)); /* clamping clears the low 3 bits */
        crypto_x25519_base(keys[i].b, priv.b);
    }
    CHECK(!wg_lookup(&w, &keys[0]));
    for (unsigned i = 0; i < PEERS; i++)
        CHECK(wg_add(&w, &keys[i]) == peers + i);
    check_all(0);
    CHECK(!wg_add(&w, &keys[PEERS]));
    CHECK(wg_add(&w, &keys[7]) == peers + 7);
    for (unsigned i = 0; i < PEERS; i += 2)
        wg_remove(&w, wg_lookup(&w, &keys[i]));
    check_all(1);
    for (unsigned i = 0; i < PEERS; i += 2)
        CHECK(wg_add(&w, &keys[i]));
    check_all(0);
    CHECK(!wg_add(&w, &keys[PEERS]));
    wg_close(&w);
    for (unsigned i = 0; i < PEERS; i++)
        CHECK(!peers[i].used);
    wg_init(&w, &priv, peers, PEERS, &cb, NULL);
    CHECK(!wg_lookup(&w, &keys[1]));
    fd_printf(1, "size struct wg_peer: %zu bytes\n", sizeof(struct wg_peer));
    fd_printf(1, "size wg peer chains: %zu bytes\n", sizeof w.peer_chains);
    return 0;
}
