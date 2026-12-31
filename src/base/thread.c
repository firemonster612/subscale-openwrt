/* Start threads with a bounded stack. */
#include "base/thread.h"
#include <pthread.h>
#include <stddef.h>

// NOLINTNEXTLINE(misc-include-cleaner) -- musl exposes pthread_t through pthread.h.
int thread_start(pthread_t *thread, size_t stack, void *(*run)(void *), void *arg)
{
    // NOLINTNEXTLINE(misc-include-cleaner) -- musl exposes pthread_attr_t through pthread.h.
    pthread_attr_t attr;
    int rc = pthread_attr_init(&attr);
    if (rc)
        return rc;
    rc = pthread_attr_setstacksize(&attr, stack);
    if (!rc)
        rc = pthread_create(thread, &attr, run, arg);
    pthread_attr_destroy(&attr);
    return rc;
}
