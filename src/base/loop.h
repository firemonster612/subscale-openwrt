/* Single-threaded epoll dispatch with caller-owned handles and monotonic timers.
 * Every call that can fail returns -1 and sets errno, as the system calls beneath it do. */
#ifndef SUBSCALE_LOOP_H
#define SUBSCALE_LOOP_H
#include <stddef.h>
#include <stdint.h>
#include <sys/epoll.h>
#include <time.h>
#define container_of(p, T, m) ((T *)((char *)(p) - offsetof(T, m)))
struct loop_fd {
    int fd;
    uint32_t events;
    void (*cb)(struct loop_fd *, uint32_t);
};
struct loop_timer {
    uint64_t when;
    void (*cb)(struct loop_timer *);
    struct loop_timer *next;
};
/* Initialize before use; reinitialization discards registrations, not owner fds.
 * Do not reinitialize or recursively run from a callback. */
int loop_init(void);
int loop_add(struct loop_fd *f);
int loop_mod(struct loop_fd *f, uint32_t events);
/* Delete before closing/freeing a handle. Safe during dispatch, even for peers. */
void loop_del(struct loop_fd *f);
/* Delete f, close its fd and mark it closed (-1); nothing when it is already closed. */
void loop_close(struct loop_fd *f);
/* Re-arming moves an existing timer. Timers are disarmed before their callback, which still
 * sees their when; a stopped timer's when is 0. */
void loop_timer_set(struct loop_timer *t, uint64_t delay_ms);
void loop_timer_stop(struct loop_timer *t);
uint64_t loop_now(void);
/* The same monotonic clock in microseconds, for round-trip times. */
uint64_t loop_now_us(void);
/* Nanosecond precision for the CLI transport's deadlines. */
uint64_t loop_now_ns(void);
/* The wall clock (CLOCK_REALTIME), for timestamps and expiry times that other machines
 * read. It can jump; time intervals with loop_now. */
struct timespec loop_wall_clock(void);
/* The wall clock at an earlier loop_now instant, as Go's mono.Time.WallTime. */
struct timespec loop_wall_at(uint64_t when_ms);
struct pollfd;
/* Poll until an absolute loop_now deadline at most INT_MAX ms ahead. Returns the ready count,
 * or -1 with errno ETIMEDOUT when none are ready by then. */
int loop_poll_until(struct pollfd *fds, unsigned count, uint64_t deadline);
/* Wait briefly (WRITE_WAIT_MS) for writable output. Start with *deadline = 0 and reuse it
 * across a batch to limit the total wait. Returns 1 when writable, 0 otherwise. */
int loop_wait_writable(int fd, uint64_t *deadline);
/* util/backoff: counts a failure in *failures, then returns min(n*n*10 ms,
 * max_ms) times a uniform [0.5,1.5) variate. Zero *failures on success; set it to
 * LOOP_BACKOFF_SATURATED to wait max_ms from the next failure on. */
enum {
    LOOP_BACKOFF_SATURATED = 1000
};
uint64_t loop_backoff(unsigned *failures, uint64_t max_ms);
int loop_run(void);
void loop_stop(void);
/* Stop the running loop on SIGINT or SIGTERM. */
int loop_stop_on_shutdown(void);
int loop_stop_on_interrupt(void);
#endif
