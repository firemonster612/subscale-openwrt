/* Timing for the hand-run benchmarks (bench_crypto, bench_system): each row repeats a step until
 * its share of run time has passed. Not a test fixture. */
#ifndef SUBSCALE_TEST_BENCH_H
#define SUBSCALE_TEST_BENCH_H
#include <stdint.h>
#include <stdlib.h>
#include <time.h>

static inline uint64_t bench_now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}
/* Run time per row from argv[1] in milliseconds, default 300. */
static inline uint64_t bench_row_ns(int argc, char **argv)
{
    return (argc > 1 ? strtoull(argv[1], NULL, 10) : 300) * 1000000u;
}
/* Units of work done (packets, bytes, calls) and the time they took. */
struct bench_result {
    uint64_t units, ns;
};
/* Calls step until row_ns has passed. step returns the units it did, 0 to stop early. */
static inline struct bench_result bench_run(uint64_t row_ns, uint64_t (*step)(void *), void *ctx)
{
    struct bench_result r = {0, 0};
    uint64_t start = bench_now_ns();
    do {
        uint64_t done = step(ctx);
        if (!done)
            break;
        r.units += done;
        r.ns = bench_now_ns() - start;
    } while (r.ns < row_ns);
    return r;
}
static inline double bench_ns_per_unit(struct bench_result r)
{
    return r.units ? (double)r.ns / (double)r.units : 0;
}
#endif
