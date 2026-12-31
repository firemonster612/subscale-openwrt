/* The tailnet lock probes' shared state and helpers (probe_tka.h). */
#include "base/bytes.h"
#include "crypto/crypto.h"
#include "probe_tka.h"
#include "tka/tka.h"
#include "tka/tka_authority.h"
#include "tka/tka_sign.h"
#include "tka/tka_store.h"
#include <string.h>

struct tka_aum probe_aum;
struct tka_authority probe_authority;
struct tka_store probe_store;
static uint8_t store_mem[TKA_MAX_AUMS * 1024];

int probe_store_open(const char *dir)
{
    return tka_store_open(&probe_store, dir, store_mem, sizeof store_mem);
}

void probe_signer(const struct probe_req *r, const char *name, struct tka_signer *s)
{
    size_t n;
    const uint8_t *seed = probe_field(r, name, &n);
    memset(s, 0, sizeof *s);
    if (seed && n == 32)
        memcpy(s->seed, seed, 32);
    crypto_ed25519_pubkey(s->pub.b, s->seed);
}

int probe_batch_next(void *ctx, unsigned i, struct tka_aum *a)
{
    const struct probe_batch *b = ctx;
    size_t at = 2;
    if (b->n < 2 || i >= be16(b->p))
        return 0;
    for (unsigned j = 0; j <= i; j++) {
        size_t len = at + 2 <= b->n ? be16(b->p + at) : (size_t)-1;
        if (len > b->n - at - 2)
            return 0;
        if (j == i) {
            if (tka_aum_load(a, b->p + at + 2, len))
                memset(a, 0, sizeof *a);
            return 1;
        }
        at += 2 + len;
    }
    return 0;
}

void probe_tka_err(int rc, const char *err)
{
    probe_err(tka_over_limit(rc) ? "limit" : err);
}
