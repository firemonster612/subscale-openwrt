/* A wrapped auth key's private key, raw or as its base64 text, is wiped from .bss and from
 * the stack once signing at login returns: when it signs, and when the credential beside it
 * does not parse. */
#include "../support/bss.h"
#include "../support/check.h"
#include "base/fmt.h"
#include "base/key.h"
#include "crypto/crypto.h"
#include "proto/json_write.h"
#include "tka/tka_authkey.h"
#include "tka/tka_json.h"
#include "tka/tka_sign.h"
#include <string.h>

static int key_left(const uint8_t seed[32], const char *text)
{
    return in_bss(seed, 32) || in_dead_stack(seed, 32) || in_bss(text, 40) ||
        in_dead_stack(text, 40);
}

static void deeplink_limit(void)
{
    char reply[256];
    struct json_w w;
    json_w_init(&w, reply, sizeof reply - 1);
    tka_deeplink_json(&w, "", TKA_DEEPLINK_MAX + 1, 0);
    reply[w.len] = 0;
    CHECK(!w.overflow &&
          !strcmp(reply,
                  "{\"IsValid\":false,\"Error\":\"this client's limit on "
                  "deeplink size (1024 bytes) was exceeded\",\"Version\":0,"
                  "\"NodeKey\":\"\",\"TLPub\":\"\",\"DeviceName\":\"\","
                  "\"OSName\":\"\",\"EmailAddress\":\"\"}"));
}

int main(void)
{
    struct tka_signer lock;
    uint8_t seed[32], nks[1024];
    struct node_public node;
    char key[TKA_AUTHKEY_MAX + 1], bad[TKA_AUTHKEY_MAX + 1];
    struct tka_authkey a;
    memset(lock.seed, 3, 32);
    crypto_ed25519_pubkey(lock.pub.b, lock.seed);
    for (unsigned i = 0; i < 32; i++)
        seed[i] = (uint8_t)(0xa5 ^ i * 29);
    memset(node.b, 9, sizeof node.b);
    CHECK(tka_wrap_authkey(key, sizeof key, "tskey-auth-k1", &lock, seed));
    const char *text = strrchr(key, '-') + 1; /* the private key's base64 */

    CHECK(tka_authkey_sign(key, &node, nks, sizeof nks, &a) && !a.failed);
    CHECK(!key_left(seed, text));
    CHECK(!tka_authkey_sign(key, &node, nks, 1, &a) && a.failed);
    CHECK_STR(a.why, "this client's limit on node key signature size (4096 bytes) was exceeded");
    CHECK(!key_left(seed, text));

    fmt(bad, sizeof bad, "tskey-auth-k1--TLAAAA-%s", text);
    CHECK(!tka_authkey_sign(bad, &node, nks, sizeof nks, &a) && !a.failed);
    CHECK_STR(a.why, "decoding wrapped auth-key: signature: invalid");
    CHECK(!key_left(seed, text));
    deeplink_limit();
    return 0;
}
