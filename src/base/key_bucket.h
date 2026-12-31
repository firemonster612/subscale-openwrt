/* The hash-chain bucket a 32-byte public key falls in. */
#ifndef SUBSCALE_KEY_BUCKET_H
#define SUBSCALE_KEY_BUCKET_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* The bucket among n for key. Keys are public, so no secret hash is needed: Fibonacci
 * hashing spreads keys that differ in any of their first four bytes, and multiply-shift
 * maps the hash onto n. */
static inline size_t key_bucket(const uint8_t key[32], size_t n)
{
    uint32_t h;
    memcpy(&h, key, sizeof h);
    h *= UINT32_C(2654435761);
    return (size_t)((uint64_t)h * n >> 32);
}
#endif
