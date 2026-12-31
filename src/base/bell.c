/* Futex wait and wake between the loop and its helper threads. */
#define _GNU_SOURCE
#include "base/bell.h"
#include "base/loop.h"
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

enum {
    BELL_FUTEX_WAIT = 128, /* FUTEX_WAIT_PRIVATE */
    BELL_FUTEX_WAKE = 129  /* FUTEX_WAKE_PRIVATE */
};
void bell_wait(_Atomic int *word, int expected)
{
    (void)syscall(SYS_futex, word, BELL_FUTEX_WAIT, expected, NULL, NULL, 0);
}
void bell_wake(_Atomic int *word)
{
    (void)syscall(SYS_futex, word, BELL_FUTEX_WAKE, 1, NULL, NULL, 0);
}
static uint64_t now_ms(void)
{
    return loop_now_ns() / 1000000;
}
int bell_take_within(_Atomic int *bell, unsigned ms)
{
    if (atomic_exchange(bell, -1) != 1) {
        uint64_t end = now_ms() + ms;
        for (uint64_t now = now_ms(); atomic_load(bell) != 1; now = now_ms()) {
            int sleeping = -1;
            if (now >= end && atomic_compare_exchange_strong(bell, &sleeping, 0))
                return 0;
            uint64_t left = end > now ? end - now : 0;
            struct timespec wait = {(time_t)(left / 1000), (long)(left % 1000) * 1000000};
            (void)syscall(SYS_futex, bell, BELL_FUTEX_WAIT, -1, &wait, NULL, 0);
        }
    }
    atomic_store(bell, 0);
    return 1;
}
