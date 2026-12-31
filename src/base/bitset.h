/* Fixed-size sets of small indexes, one bit each, in caller-owned byte arrays. */
#ifndef SUBSCALE_BITSET_H
#define SUBSCALE_BITSET_H
#include <stddef.h>
#include <stdint.h>

/* The bytes a set of indexes below n needs. */
#define BITSET_BYTES(n) (((n) + 7) / 8)

static inline void bitset_set(uint8_t *set, size_t i)
{
    set[i / 8] |= (uint8_t)(1u << i % 8);
}
static inline void bitset_clear(uint8_t *set, size_t i)
{
    set[i / 8] &= (uint8_t)~(1u << i % 8);
}
static inline int bitset_test(const uint8_t *set, size_t i)
{
    return set[i / 8] >> i % 8 & 1;
}
#endif
