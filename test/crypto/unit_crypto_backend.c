/* Check the process memory policy at the first OpenSSL call during startup. */
#include "../support/check.h"
#include "../support/wrap.h"
#include <errno.h>
#include <openssl/crypto.h>
#include <stdint.h>
#include <sys/prctl.h>

static int checked;

__attribute__((constructor(101))) static void allow_huge_pages(void)
{
    (void)prctl(PR_SET_THP_DISABLE, 0L, 0L, 0L, 0L);
}

int __real_OPENSSL_init_crypto(uint64_t opts, const OPENSSL_INIT_SETTINGS *settings);
int __wrap_OPENSSL_init_crypto(uint64_t opts, const OPENSSL_INIT_SETTINGS *settings)
{
    int disabled = prctl(PR_GET_THP_DISABLE, 0L, 0L, 0L, 0L);
    CHECK(disabled == 1 || (disabled < 0 && errno == EINVAL));
    checked = 1;
    return __real_OPENSSL_init_crypto(opts, settings);
}
WRAP_STUB(OPENSSL_init_crypto);

int main(void)
{
    CHECK(checked);
    return 0;
}
