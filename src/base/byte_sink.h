/* The callback type every layer uses to hand bytes on: to a socket, a parser or a buffer. */
#ifndef SUBSCALE_BYTE_SINK_H
#define SUBSCALE_BYTE_SINK_H
#include <stddef.h>
#include <stdint.h>

/* Takes the n bytes at p, which are borrowed for the call. Returns 0 when it took them all;
 * anything else is an error the caller passes on or fails on. */
typedef int byte_sink_fn(void *ctx, const uint8_t *p, size_t n);
#endif
