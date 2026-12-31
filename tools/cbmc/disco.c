/* Disco packets: the envelope of any datagram of at most 200 bytes, which arrives from the
 * internet unauthenticated, and disco_parse on any decrypted message of at most 200 bytes.
 * 200 holds a CallMeMaybeVia or allocation response (142 and 146 bytes) with two endpoints
 * and a padded Ping; longer messages only repeat the 18-byte endpoint loop, whose count is
 * capped at DISCO_MAX_ENDPOINTS before it runs.
 * cbmc-sources: src/proto/disco.c src/base/netaddr.c
 * cbmc-flags: --unwind 33 --object-bits 10
 */
#include "proto/disco.h"
#include "cbmc.h"

enum {
    MAX = 200
};

void harness(void)
{
    size_t n;
    const uint8_t *p = cbmc_input(MAX, &n);
    struct disco_envelope env;
    if (!disco_envelope_parse(&env, p, n)) {
        __CPROVER_assert(env.ciphertext + env.ciphertext_len == p + n,
                         "the ciphertext ends with the datagram");
        __CPROVER_assert(env.nonce >= p && env.nonce + 24 <= env.ciphertext,
                         "the nonce lies inside the datagram");
    }
    static struct disco_msg m;
    if (!disco_parse(&m, p, n))
        __CPROVER_assert(m.nendpoints <= DISCO_MAX_ENDPOINTS, "endpoints fit their storage");
}
