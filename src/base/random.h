/* OS entropy for keys, nonces, transaction IDs and jitter. */
#ifndef SUBSCALE_RANDOM_H
#define SUBSCALE_RANDOM_H
#include <stddef.h>
/* Fills the buffer or aborts if the OS entropy sources fail. */
void random_bytes(void *buf, size_t n);
#endif
