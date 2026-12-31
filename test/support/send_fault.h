/* A send() replacement for tests of short and blocked writes: while
 * send_fault_fragment is nonzero, every third call fails with EAGAIN and the
 * others write at most send_fault_fragment bytes, and send_fault_each, if set,
 * runs first (a test can move its clock with it). Include it once per binary. */
#ifndef SUBSCALE_TEST_SEND_FAULT_H
#define SUBSCALE_TEST_SEND_FAULT_H
#include <errno.h>
#include <stddef.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

static unsigned send_fault_fragment, send_fault_calls, send_fault_short, send_fault_blocked;
static void (*send_fault_each)(void);
ssize_t send(int fd, const void *p, size_t n, int flags)
{
    if (send_fault_fragment) {
        if (send_fault_each)
            send_fault_each();
        if (++send_fault_calls % 3 == 0) {
            send_fault_blocked++;
            errno = EAGAIN;
            return -1;
        }
        if (n > send_fault_fragment) {
            send_fault_short++;
            n = send_fault_fragment;
        }
    }
    return syscall(SYS_sendto, fd, p, n, flags, NULL, 0);
}
#endif
