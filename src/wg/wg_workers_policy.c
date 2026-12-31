/* How many cipher helpers run: the limit from UTS_LEVEL, UTS_CRYPTO_WORKERS and the CPUs,
 * the loop CPU samples that start and grow them, the stand-down when they do not help, and
 * the idle timer that stops them. Asked once per group; never on the per-packet path. */
#define _GNU_SOURCE
#include "wg/wg_bulk.h"
#if WG_CRYPTO_WORKERS
#include "base/loop.h"
#include "base/parse.h"
#include "wg/wg_workers.h"
#include <sched.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>
enum {
    HELPER_SPINS = 2048, /* polls an idle helper makes before it parks */
#if defined(__x86_64__)
    MAX_SPINS = 128, /* leave the CPU to packet I/O between short x86 cipher groups */
    MAX_HELPERS = 2, /* a third helper adds little throughput to short groups on x86 */
#else
    MAX_SPINS = HELPER_SPINS,
    MAX_HELPERS = WG_CRYPTO_WORKERS,
#endif
    SAMPLE_MS = 32,     /* the loop CPU window that starts and grows helpers */
    SAMPLE_GROUPS = 32, /* groups per stand-down decision */
    /* Involuntary context switches per stand-down sample that, with under half a core of
     * loop CPU, mean the host is too busy for helpers. */
    PREEMPT_SWITCHES = 8,
    IDLE_MS = 250,  /* helpers stop this long after the last group */
    RETRY_MS = 1000 /* a stand-down lasts this long */
};
/* A UTS_LEVEL value. Every level is one thread when idle. */
struct level {
    const char *name;
    unsigned helpers; /* the most helpers, before the CPU and build caps */
    uint8_t gradual;  /* start one helper on a saturated loop and grow on the next */
    unsigned spins;   /* polls an idle helper makes before it parks */
};
enum {
    LEVEL_ECO = 0,
    LEVEL_BALANCED = 1,
    LEVEL_MAX = 2
};
static const struct level levels[] = {
    {"eco", 0, 0, HELPER_SPINS},                      /* one thread */
    {"balanced", 2, 1, HELPER_SPINS},                 /* helpers only while the loop saturates */
    [LEVEL_MAX] = {"max", MAX_HELPERS, 0, MAX_SPINS}, /* start at the first bulk group */
};
static void idle(struct loop_timer *timer);
static struct {
    unsigned limit;  /* the most helpers; 0 when off */
    unsigned target; /* helpers the next group runs with */
    unsigned spins;
    uint8_t gradual, cooling;
    unsigned groups, packets, helped; /* this stand-down sample */
    uint64_t last_bulk;
    /* The loop's CPU over the last SAMPLE_MS window: one sample answers whether to start or
     * grow helpers and whether to lend a send. */
    struct {
        uint64_t wall, cpu;
        uint64_t started; /* the window whose sample started the first helper */
        uint8_t saturated;
    } load;
    /* Packet share alone misses a busy host where all the claimants lose CPU time. */
    struct {
        uint64_t wall_us, cpu_us;
        long switches;
        uint8_t starved; /* the previous sample was starved too */
    } pressure;
    struct loop_timer timer;
} policy = {.timer = {.cb = idle}};

/* Whether the loop lost the CPU over the last two stand-down samples. One starved sample is
 * ordinary scheduling noise on a small device. */
static int preempted(void)
{
    // NOLINTNEXTLINE(misc-include-cleaner) -- sys/resource.h provides rusage on musl and glibc.
    struct rusage r;
    if (getrusage(RUSAGE_THREAD, &r))
        return 0;
    uint64_t now = loop_now_us();
    uint64_t cpu = ((uint64_t)r.ru_utime.tv_sec + (uint64_t)r.ru_stime.tv_sec) * 1000000 +
        (uint64_t)r.ru_utime.tv_usec + (uint64_t)r.ru_stime.tv_usec;
    int starved = policy.pressure.wall_us &&
        r.ru_nivcsw - policy.pressure.switches >= PREEMPT_SWITCHES &&
        (cpu - policy.pressure.cpu_us) * 2 < now - policy.pressure.wall_us;
    int busy = starved && policy.pressure.starved;
    policy.pressure.wall_us = now;
    policy.pressure.cpu_us = cpu;
    policy.pressure.switches = r.ru_nivcsw;
    policy.pressure.starved = (uint8_t)starved;
    return busy;
}
/* Once per SAMPLE_MS window with a qualifying group: was the loop busy at least 4/5 of it? */
static void sample_load(uint64_t now)
{
    uint64_t elapsed = now - policy.load.wall;
    if (elapsed < SAMPLE_MS)
        return;
    struct timespec ts;
    // NOLINTNEXTLINE(misc-include-cleaner) -- musl exposes this clock through time.h.
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts))
        return;
    uint64_t cpu = (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
    policy.load.saturated = policy.load.wall && elapsed <= (uint64_t)SAMPLE_MS * 2 &&
        cpu - policy.load.cpu >= elapsed * 4 / 5;
    policy.load.wall = now;
    policy.load.cpu = cpu;
}
/* Start over from the first helper, as before any bulk traffic. */
static void reset(void)
{
    wg_bulk_drain();
    policy.groups = policy.packets = policy.helped = 0;
    policy.target = policy.gradual ? 1 : policy.limit;
    policy.load.wall = 0;
    policy.load.saturated = 0;
}
static void idle(struct loop_timer *t)
{
    uint64_t age = loop_now() - policy.last_bulk;
    if (policy.cooling)
        policy.cooling = 0;
    else if (age < IDLE_MS) {
        loop_timer_set(t, IDLE_MS - age);
        return;
    }
    loop_timer_stop(t);
    reset();
}
void wg_workers_close(void)
{
    loop_timer_stop(&policy.timer);
    wg_bulk_drain();
    policy.limit = policy.target = policy.gradual = policy.cooling = 0;
    policy.groups = policy.packets = policy.helped = 0;
    policy.load.wall = 0;
    policy.load.saturated = 0;
}
/* The CPUs this thread may run on, less the loop's own. */
static unsigned spare_cpus(void)
{
    cpu_set_t affinity;
    if (sched_getaffinity(0, sizeof affinity, &affinity))
        return 0;
    int count = CPU_COUNT(&affinity);
    return count > 1 ? (unsigned)count - 1 : 0;
}
/* The level called name, or NULL. */
static const struct level *find_level(const char *name)
{
    for (size_t i = 0; name && i < sizeof levels / sizeof levels[0]; i++)
        if (!strcmp(name, levels[i].name))
            return &levels[i];
    return NULL;
}
/* The UTS_LEVEL row, or WG_DEFAULT_LEVEL's, with UTS_CRYPTO_WORKERS, when set, as the helper
 * count. */
static struct level chosen_level(void)
{
    const struct level *found = find_level(getenv("UTS_LEVEL"));
    if (!found)
        found = find_level(WG_DEFAULT_LEVEL);
    struct level l = found ? *found : levels[LEVEL_BALANCED];
    const char *count = getenv("UTS_CRYPTO_WORKERS");
    uint64_t n;
    if (count) {
        l.gradual = 0;
        l.helpers = 0;
        if (!parse_u64(count, strlen(count), 10, &n))
            l.helpers = n < WG_CRYPTO_WORKERS ? (unsigned)n : WG_CRYPTO_WORKERS;
    }
    return l;
}
unsigned wg_workers_init(void)
{
    wg_workers_close();
    struct level l = chosen_level();
    unsigned limit = spare_cpus();
    if (limit > l.helpers)
        limit = l.helpers;
    policy.limit = limit < WG_CRYPTO_WORKERS ? limit : WG_CRYPTO_WORKERS;
    policy.gradual = l.gradual;
    policy.spins = l.spins;
    policy.target = policy.gradual ? 1 : policy.limit;
    /* Where the pipeline is built, balanced and max run it. Per-group helpers alone fall behind
     * the stock client on desktop unless they spin between groups, which costs most of a core.
     * eco never pipelines, even when UTS_CRYPTO_WORKERS starts helpers. */
    return l.name == levels[LEVEL_ECO].name ? 0 : policy.limit;
}
int wg_workers_enabled(void)
{
    return policy.limit && !policy.cooling;
}
unsigned wg_policy_group(uint64_t now)
{
    if (!wg_workers_enabled())
        return 0;
    sample_load(now);
    unsigned live = wg_workers_live();
    if (policy.gradual && !live && !policy.load.saturated)
        return 0;
    if (policy.gradual && live && policy.load.saturated && policy.load.wall != policy.load.started)
        policy.target = policy.limit;
    if (!live) {
        policy.pressure.wall_us = 0;
        policy.load.started = policy.load.wall;
    }
    live = wg_workers_start(policy.target, policy.spins);
    if (live < policy.target)
        policy.target = policy.limit = live;
    if (!live)
        return 0;
    policy.last_bulk = now;
    if (!policy.timer.when)
        loop_timer_set(&policy.timer, IDLE_MS);
    return live;
}
int wg_policy_sendable(void)
{
    return wg_workers_live() && policy.load.saturated;
}
void wg_policy_group_done(unsigned count, unsigned own)
{
    policy.packets += count;
    policy.helped += count - own;
    if (++policy.groups < SAMPLE_GROUPS)
        return;
    /* Helpers that carried most of the sample were getting CPU: a loop with little CPU time was
     * then waiting for them, not starved by the host. */
    int busy = preempted() && policy.helped * 4 < policy.packets * 3;
    if (policy.helped * 16 < policy.packets || busy) {
        wg_bulk_drain();
        policy.cooling = 1;
        loop_timer_set(&policy.timer, RETRY_MS);
    }
    policy.groups = policy.packets = policy.helped = 0;
}
#endif
