/* How the loop and its helper threads wake each other: a thread sleeps on a 32-bit word until
 * another changes it and wakes it (a process-private Linux futex). A bell, built on that, has
 * one ringer and one taker; the pipeline's rings pass each entry along with them. */
#ifndef SUBSCALE_BELL_H
#define SUBSCALE_BELL_H
#include <stdatomic.h>
/* Sleep while *word holds expected. It may return early, so the caller checks again. */
void bell_wait(_Atomic int *word, int expected);
/* Wake one thread sleeping on word. */
void bell_wake(_Atomic int *word);
/* Ring the bell: 1 is rung, 0 is quiet and -1 means the taker sleeps. */
static inline void bell_ring(_Atomic int *bell)
{
    if (atomic_exchange(bell, 1) < 0)
        bell_wake(bell);
}
/* Wait until the bell rings, then quiet it. */
static inline void bell_take(_Atomic int *bell)
{
    if (atomic_exchange(bell, -1) != 1) {
        while (atomic_load(bell) != 1)
            bell_wait(bell, -1);
    }
    atomic_store(bell, 0);
}
/* bell_take for at most ms milliseconds. Returns 1 when it rang, or 0, leaving it quiet, when
 * ms passed first; a later ring then waits for the next take. */
int bell_take_within(_Atomic int *bell, unsigned ms);
#endif
