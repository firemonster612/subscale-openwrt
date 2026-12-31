/* The one way the daemon starts a thread. Only the WireGuard cipher helpers and the bulk
 * pipeline run threads; everything else runs on the event loop. */
#ifndef SUBSCALE_THREAD_H
#define SUBSCALE_THREAD_H
#include <pthread.h>
#include <stddef.h>
/* Start run(arg) on a new thread with a stack of stack bytes. Returns 0 or an error number. */
int thread_start(pthread_t *thread, size_t stack, void *(*run)(void *), void *arg);
#endif
