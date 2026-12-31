/* The ld --wrap=syscall wrapper for one unit-test binary. Including this header defines
 * __wrap_syscall, which hands every syscall() the code under test makes to the test's own
 * test_syscall; that function changes the calls it cares about and passes the rest to
 * test_syscall_real. Include it from the test's one .c file, which links with
 * -Wl,--wrap=syscall. */
#ifndef SUBSCALE_TEST_SYSCALL_WRAP_H
#define SUBSCALE_TEST_SYSCALL_WRAP_H
#include "wrap.h"
#include <stdarg.h>
#include <unistd.h>

long __real_syscall(long number, ...);
long __wrap_syscall(long number, ...);
static long test_syscall(long number, const long a[6]);

static inline long test_syscall_real(long number, const long a[6])
{
    return __real_syscall(number, a[0], a[1], a[2], a[3], a[4], a[5]);
}
/* Every system call the code under test makes through syscall(): six arguments at most.
 * On x86_64 and aarch64 each travels in a register, so reading six longs, as musl's own
 * syscall() does, picks up unused registers the kernel ignores. */
long __wrap_syscall(long number, ...)
{
    va_list args;
    va_start(args, number);
    long a[6];
    for (int i = 0; i < 6; i++)
        a[i] = va_arg(args, long);
    va_end(args);
    return test_syscall(number, a);
}
WRAP_STUB(syscall);
#endif
