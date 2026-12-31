/* The TUN capture tap. Only the event loop attaches a sink or emits packets. */
#ifndef SUBSCALE_ENGINE_CAPTURE_H
#define SUBSCALE_ENGINE_CAPTURE_H
#include "engine/engine.h"
#include <stddef.h>
#include <stdint.h>

#ifndef UTS_OMIT_CAPTURE
extern engine_capture_fn *engine_capture_sink;
static inline __attribute__((always_inline)) void
engine_capture(enum engine_capture_path path, const uint8_t *ip, size_t n, const uint8_t *dnat)
{
    if (__builtin_expect(engine_capture_sink != NULL, 0))
        engine_capture_sink(path, ip, n, dnat);
}
#else
static inline void engine_capture(enum engine_capture_path path, const uint8_t *ip, size_t n,
                                  const uint8_t *dnat)
{
    (void)path;
    (void)ip;
    (void)n;
    (void)dnat;
}
#endif
#endif
