/* OS entropy fills whole buffers, including requests past getrandom's 256-byte chunk. */
#include "../support/check.h"
#include "base/random.h"
#include <string.h>

int main(void)
{
    unsigned char a[600] = {0}, b[600] = {0}, zero[600] = {0};
    random_bytes(a, sizeof a);
    random_bytes(b, sizeof b);
    /* Each 600-byte draw is all zero, or equal to the other, with probability 2^-4800. */
    CHECK(memcmp(a, zero, sizeof a) && memcmp(a + 512, zero, 88) && memcmp(a, b, sizeof a));
    return 0;
}
