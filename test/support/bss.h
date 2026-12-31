/* Whether some bytes are anywhere in the process's .bss, or in the stack below the caller
 * where functions that returned left their locals: for tests that a secret was wiped. The
 * scans cross the sanitizer's redzones, so they are not instrumented. */
#ifndef SUBSCALE_TEST_BSS_H
#define SUBSCALE_TEST_BSS_H
#include <stddef.h>
extern char __bss_start[], _end[];
__attribute__((no_sanitize("address"))) static int in_bss(const void *bytes, size_t n)
{
    const char *p = bytes;
    for (const char *at = __bss_start; at + n <= _end; at++) {
        size_t i = 0;
        while (i < n && at[i] == p[i])
            i++;
        if (i == n)
            return 1;
    }
    return 0;
}
__attribute__((noinline, unused, no_sanitize("address"))) static int
in_dead_stack(const void *bytes, size_t n)
{
    const char *p = bytes, *top = __builtin_frame_address(0);
    for (const char *at = top - 65536; at + n <= top; at++) {
        size_t i = 0;
        while (i < n && at[i] == p[i])
            i++;
        if (i == n)
            return 1;
    }
    return 0;
}
#endif
