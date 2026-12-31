/* Nondeterministic inputs for the CBMC proofs in tools/cbmc. */
#ifndef SUBSCALE_CBMC_H
#define SUBSCALE_CBMC_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

/* CBMC gives every undefined nondet_* function an arbitrary value per call. */
bool nondet_bool(void);
int nondet_int(void);
unsigned nondet_unsigned(void);
size_t nondet_size_t(void);

/* Any input of at most max bytes, in an allocation of exactly its length, so a read one past
 * the end is out of bounds. *n receives the length. */
static inline uint8_t *cbmc_input(size_t max, size_t *n)
{
    *n = nondet_size_t();
    __CPROVER_assume(*n <= max);
    uint8_t *p = malloc(*n); /* arbitrary contents */
    __CPROVER_assume(p != NULL);
    return p;
}

/* Any text of at most max bytes, NUL-terminated at s[*n] and possibly before. */
static inline char *cbmc_string(size_t max, size_t *n)
{
    *n = nondet_size_t();
    __CPROVER_assume(*n <= max);
    char *s = malloc(*n + 1);
    __CPROVER_assume(s != NULL);
    s[*n] = 0;
    return s;
}

/* Whether [p, p + n) lies inside [base, base + size). */
#define CBMC_WITHIN(p, n, base, size) \
    ((const uint8_t *)(p) >= (const uint8_t *)(base) && \
     (size_t)((const uint8_t *)(p) - (const uint8_t *)(base)) <= (size) && \
     (n) <= (size) - (size_t)((const uint8_t *)(p) - (const uint8_t *)(base)))
#endif
