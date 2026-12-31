/* Local crypto invariants and recoverable OpenSSL errors. */
#ifndef SUBSCALE_CRYPTO_BACKEND_H
#define SUBSCALE_CRYPTO_BACKEND_H
#include <stdlib.h>
/* Only local invariants may terminate; untrusted inputs must return failure. */
static inline void crypto_require(int ok)
{
    if (!ok)
        abort();
}
/* Convert an OpenSSL success predicate to 0/-1, discarding recovered errors. */
int crypto_result(int ok);
#endif
