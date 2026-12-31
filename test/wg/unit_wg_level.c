/* Each UTS_LEVEL value, and UTS_CRYPTO_WORKERS over it, starts and grows its helpers. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "wg/wg_bulk.h"
#include <stdlib.h>
#if WG_CRYPTO_WORKERS
#include "../support/clock.h"
#include "../support/syscall_wrap.h"
#include "base/loop.h"
#include "wg/wg_workers.h"
#include <sched.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>

static unsigned affinity_cpus;
int __wrap_sched_getaffinity(pid_t pid, size_t size, cpu_set_t *set)
{
    CHECK(pid == 0 && size == sizeof *set);
    CPU_ZERO(set);
    for (unsigned i = 0; i < affinity_cpus; i++)
        CPU_SET(i, set);
    return 0;
}
WRAP_STUB(sched_getaffinity);
/* The loop's CPU time, in ms, as the policy samples it through test/support/clock.h. */
static uint64_t loop_cpu_ms;
static long test_syscall(long number, const long a[6])
{
    if (number != TEST_CLOCK_GETTIME || a[0] != CLOCK_THREAD_CPUTIME_ID)
        return test_syscall_real(number, a);
    *(struct timespec *)a[1] =
        (struct timespec){(time_t)(loop_cpu_ms / 1000), (long)(loop_cpu_ms % 1000) * 1000000};
    return 0;
}

/* Under level and workers (NULL: unset) on cpus CPUs: the helpers the first bulk group runs
 * with, and the helpers after two windows of a saturated loop. */
struct helpers {
    unsigned first, grown;
};
static struct helpers run(const char *level, const char *workers, unsigned cpus)
{
    CHECK(level ? !setenv("UTS_LEVEL", level, 1) : !unsetenv("UTS_LEVEL"));
    CHECK(workers ? !setenv("UTS_CRYPTO_WORKERS", workers, 1) : !unsetenv("UTS_CRYPTO_WORKERS"));
    affinity_cpus = cpus;
    wg_workers_init();
    int enabled = wg_workers_enabled();
    struct helpers h = {.first = wg_policy_group(1000)};
    loop_cpu_ms += 32;
    unsigned started = wg_policy_group(1032);
    /* The sample that started a helper does not also grow the pool. */
    CHECK(wg_policy_group(1033) == started);
    loop_cpu_ms += 32;
    h.grown = wg_policy_group(1064);
    CHECK(enabled == (h.grown != 0));
    wg_workers_close();
    return h;
}
static void expect(const char *level, const char *workers, unsigned cpus, unsigned first,
                   unsigned grown)
{
    struct helpers h = run(level, workers, cpus);
    CHECK(h.first == first && h.grown == grown);
}
/* Unset or unknown, UTS_LEVEL is the build's default level. */
static void expect_default(const char *level)
{
    struct helpers got = run(level, NULL, 8), want = run(WG_DEFAULT_LEVEL, NULL, 8);
    CHECK(got.first == want.first && got.grown == want.grown);
}
int main(void)
{
    CHECK(!loop_init());
    unsigned all = WG_CRYPTO_WORKERS < 7 ? WG_CRYPTO_WORKERS : 7;
    unsigned two = WG_CRYPTO_WORKERS < 2 ? WG_CRYPTO_WORKERS : 2; /* the build limit caps it */
    expect_default(NULL);
    expect_default("unknown");
    expect("balanced", NULL, 8, 0, two);
    expect("balanced", NULL, 2, 0, 1);
    expect("eco", NULL, 8, 0, 0);
#if defined(__x86_64__)
    expect("max", NULL, 8, two, two);
#else
    expect("max", NULL, 8, all, all);
#endif
    expect("max", "7", 8, all, all);
    expect("max", NULL, 2, 1, 1);
    expect("max", NULL, 1, 0, 0);
    expect("eco", "1", 8, 1, 1);
    expect("max", "0", 8, 0, 0);
    /* The pipeline's cipher threads per ring: balanced and max run it, eco never. */
    CHECK(!unsetenv("UTS_CRYPTO_WORKERS"));
    CHECK(!setenv("UTS_LEVEL", "balanced", 1));
    CHECK(wg_workers_init() == two);
    CHECK(!setenv("UTS_LEVEL", "eco", 1) && !wg_workers_init());
    CHECK(!setenv("UTS_LEVEL", "max", 1) && wg_workers_init());
    CHECK(!setenv("UTS_CRYPTO_WORKERS", "0", 1) && !wg_workers_init());
    CHECK(!setenv("UTS_LEVEL", "eco", 1) && !setenv("UTS_CRYPTO_WORKERS", "1", 1));
    CHECK(!wg_workers_init());
    wg_workers_close();
    return 0;
}
#else
/* Without helpers in the build, every level is eco. */
int main(void)
{
    const char *levels[] = {"eco", "balanced", "max", "unknown"};
    for (unsigned i = 0; i < sizeof levels / sizeof levels[0]; i++) {
        CHECK(!setenv("UTS_LEVEL", levels[i], 1));
        wg_workers_init();
        CHECK(!wg_workers_enabled());
    }
    return 0;
}
#endif
