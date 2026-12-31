/* Test-only entry points into Tailnet Lock, for AUMs that no trusted key signed. Product code
 * never calls these. */
#ifndef SUBSCALE_TKA_TESTING_H
#define SUBSCALE_TKA_TESTING_H
#include "tka/tka.h"

/* Trusts a without checking it, for tests of tka_state_apply and tka_store_commit on unsigned
 * AUMs. */
struct tka_verified tka_test_verified(const struct tka_aum *a);
#endif
