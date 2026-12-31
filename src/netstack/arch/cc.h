/* Adapt lwIP diagnostics, entropy and compiler types to the Linux toolchain. */
#ifndef SUBSCALE_CC_H
#define SUBSCALE_CC_H
#include "base/log.h"
#include "base/random.h"
#include <stdint.h>
#include <stdlib.h>
#include <sys/types.h>

#if !defined(BYTE_ORDER) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define BYTE_ORDER BIG_ENDIAN
#endif

/* lwIP 2.2.1 uses this macro to detect libc's ssize_t under strict C11. */
#ifndef SSIZE_MAX
#define SSIZE_MAX INTPTR_MAX
#endif

static inline uint32_t netstack_lwip_random(void)
{
    uint32_t value;
    random_bytes(&value, sizeof value);
    return value;
}

#define LWIP_RAND() netstack_lwip_random()
#define LWIP_PLATFORM_DIAG(message) log_printf message
#define LWIP_PLATFORM_ASSERT(message) \
    do { \
        log_printf("lwIP assertion: %s", message); \
        abort(); \
    } while (0)
#endif
