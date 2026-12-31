/* Failed OpenSSL operations leave the error queue empty. */
#include "kat.h"
#include <openssl/err.h>

static void test_error_queue(void)
{
    uint8_t key[32] = {1}, zero[32] = {0}, out[32];
    ERR_clear_error();
    crypto_x25519(out, key, zero);
    CHECK_ROW("low-order X25519 yields zero", !memcmp(out, zero, sizeof out));
    CHECK_ROW("failed X25519 clears OpenSSL error queue", ERR_peek_error() == 0);
    crypto_sha256(out, "ok", 2);
    CHECK_ROW("successful SHA256 inherits no stale errors", ERR_peek_error() == 0);
    uint8_t sig[64] = {0};
    CHECK_ROW("Ed25519 rejection clears error queue",
              crypto_ed25519_verify(sig, NULL, 0, zero) == -1 && ERR_peek_error() == 0);
}

int main(void)
{
    test_error_queue();
    return 0;
}
