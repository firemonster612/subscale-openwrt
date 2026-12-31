/* A bitset's bytes, and that setting one index sets only it. */
#include "../support/check.h"
#include "base/bitset.h"
#include "base/fmt.h"
#include <stdint.h>

int main(void)
{
    _Static_assert(BITSET_BYTES(0) == 0 && BITSET_BYTES(1) == 1 && BITSET_BYTES(8) == 1 &&
                       BITSET_BYTES(9) == 2,
                   "a bitset holds eight indexes per byte");
    uint8_t set[BITSET_BYTES(20)] = {0};
    bitset_set(set, 0);
    bitset_set(set, 9);
    bitset_set(set, 19);
    for (size_t i = 0; i < 20; i++)
        CHECK(bitset_test(set, i) == (i == 0 || i == 9 || i == 19));
    CHECK(set[0] == 0x01 && set[1] == 0x02 && set[2] == 0x08);
    return 0;
}
