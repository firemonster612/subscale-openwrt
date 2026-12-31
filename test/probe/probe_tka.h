/* What the tailnet lock probes (probe_tka*.c) share: the scratch state a request starts
 * afresh, the signer a request names, a batch of updates for tka_inform, and the error
 * reply for our bounds. */
#ifndef SUBSCALE_TEST_PROBE_TKA_H
#define SUBSCALE_TEST_PROBE_TKA_H
#include "probe.h"
#include "tka/tka.h"
#include "tka/tka_authority.h"
#include "tka/tka_sign.h"
#include "tka/tka_store.h"
#include <stddef.h>
#include <stdint.h>

/* One request's AUM, authority and store; each op loads or opens what it uses. */
extern struct tka_aum probe_aum;
extern struct tka_authority probe_authority;
extern struct tka_store probe_store;

/* Opens probe_store in memory, or in directory dir when it is not NULL. */
int probe_store_open(const char *dir);

/* The signer whose 32-byte seed is field name; the zero seed when absent or malformed. */
void probe_signer(const struct probe_req *r, const char *name, struct tka_signer *s);

/* A batch of updates: u16 count, then u16 length and bytes per AUM. */
struct probe_batch {
    const uint8_t *p;
    size_t n;
};
/* tka_next_aum over a struct probe_batch. An AUM that does not load is handed on zeroed,
 * so it fails verification and Inform rejects the batch. */
int probe_batch_next(void *ctx, unsigned i, struct tka_aum *a);

/* Replies "limit" for an rc over one of our bounds (tka_over_limit), otherwise err. */
void probe_tka_err(int rc, const char *err);

#endif
