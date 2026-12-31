/* Initialize crypto libraries without loading the firmware provider config. */
#include "crypto/crypto_backend.h"
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <sodium/core.h>
#include <stddef.h>
#include <sys/prctl.h>
int crypto_result(int ok)
{
    if (!ok)
        ERR_clear_error();
    return ok ? 0 : -1;
}
__attribute__((constructor)) static void initialize(void)
{
    /* With THP=always, OpenSSL's first static write can fault a whole 2 MiB
     * page before main. Disable THP before initializing either library. */
    // NOLINTNEXTLINE(misc-include-cleaner) -- musl provides this in sys/prctl.h.
    (void)prctl(PR_SET_THP_DISABLE, 1L, 0L, 0L, 0L);
    /* All requirements below run before any network I/O, using only local
     * algorithms, fixed key sizes and allocations. No peer can trigger them.
     * The router's openssl.cnf activates the legacy provider; ignore that config. */
    crypto_require(
        OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG | OPENSSL_INIT_NO_LOAD_CRYPTO_STRINGS |
                                OPENSSL_INIT_NO_ADD_ALL_CIPHERS | OPENSSL_INIT_NO_ADD_ALL_DIGESTS,
                            NULL) == 1);
    crypto_require(sodium_init() >= 0);
}
