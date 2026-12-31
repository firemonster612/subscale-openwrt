/* Implement OpenSSH PROTOCOL.chacha20poly1305 with original ChaCha20 and Poly1305. */
#include "base/bytes.h"
#include "crypto/crypto.h"
#include "crypto/crypto_ssh.h"
#include <sodium/crypto_onetimeauth_poly1305.h>
#include <sodium/crypto_stream_chacha20.h>
#include <stddef.h>
#include <stdint.h>

void crypto_ssh_length(uint8_t out[4], const uint8_t in[4], const uint8_t key[64], uint32_t seq)
{
    uint8_t nonce[8];
    put_be64(nonce, seq);
    crypto_stream_chacha20_xor_ic(out, in, 4, nonce, 0, key + 32);
}

void crypto_ssh_seal(uint8_t *packet, size_t n, const uint8_t key[64], uint32_t seq)
{
    uint8_t nonce[8], poly[32];
    put_be64(nonce, seq);
    crypto_stream_chacha20(poly, sizeof poly, nonce, key);
    crypto_ssh_length(packet, packet, key, seq);
    crypto_stream_chacha20_xor_ic(packet + 4, packet + 4, n - 4, nonce, 1, key);
    crypto_onetimeauth_poly1305(packet + n, packet, n, poly);
    crypto_wipe(poly, sizeof poly);
}

int crypto_ssh_open(uint8_t *packet, size_t n, const uint8_t key[64], uint32_t seq)
{
    if (n < 20)
        return -1;
    uint8_t nonce[8], poly[32];
    put_be64(nonce, seq);
    crypto_stream_chacha20(poly, sizeof poly, nonce, key);
    int result = crypto_onetimeauth_poly1305_verify(packet + n - 16, packet, n - 16, poly);
    crypto_wipe(poly, sizeof poly);
    if (result)
        return -1;
    crypto_ssh_length(packet, packet, key, seq);
    crypto_stream_chacha20_xor_ic(packet + 4, packet + 4, n - 20, nonce, 1, key);
    return 0;
}
