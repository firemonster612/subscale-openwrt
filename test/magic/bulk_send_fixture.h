/* Drive the WireGuard-to-UDP handoff and hold sendmmsg until the loop joins it. */
#ifndef SUBSCALE_TEST_BULK_SEND_FIXTURE_H
#define SUBSCALE_TEST_BULK_SEND_FIXTURE_H
#include "../support/check.h"
#include "../support/clock.h"
#include "../support/wrap.h"
#include "../wg/wg_bulk_fixture.h"
#include "base/bytes.h"
#include "magic/magic_net_internal.h"
#include "magic/magicsock.h"
#include "wg/wg_bulk.h"
#include "wg/wg_lease.h"
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static _Atomic int bulk_send_entered, bulk_send_release;
static ino_t bulk_send_inode;
static pthread_t bulk_send_main;
static _Atomic unsigned bulk_send_cpu_ms;
enum {
    BULK_SEND_COUNT = 12,
    BULK_SEND_SIZE = 512
};

/* The test's syscall wrapper supplies CPU samples and pauses the helper before the kernel send. */
static int bulk_send_cpu_sample(long number, const long a[6])
{
    if (!bulk_send_cpu_ms || number != TEST_CLOCK_GETTIME || a[0] != CLOCK_THREAD_CPUTIME_ID)
        return 0;
    struct timespec *ts = (struct timespec *)a[1];
    *ts = (struct timespec){.tv_nsec = (long)bulk_send_cpu_ms * 1000000};
    return 1;
}
static int bulk_send_hold_send(int fd)
{
    if (!bulk_send_cpu_ms || pthread_equal(bulk_send_main, pthread_self()))
        return 0;
    atomic_store(&bulk_send_entered, 1);
    while (!atomic_load(&bulk_send_release))
        sched_yield();
    struct stat st;
    CHECK(!fstat(fd, &st) && st.st_ino == bulk_send_inode);
    return 1;
}
void __real_wg_workers_wait_send(void);
void __wrap_wg_workers_wait_send(void)
{
    atomic_store(&bulk_send_release, 1);
    __real_wg_workers_wait_send();
}
WRAP_STUB(wg_workers_wait_send);

static unsigned bulk_send_seal(const struct node_public *peer, uint64_t now)
{
    struct wg_work jobs[BULK_SEND_COUNT];
    for (unsigned i = 0; i < BULK_SEND_COUNT; i++) {
        uint8_t *buf = magic_tx_slot(i), *ip = buf + WG_HEADER_SIZE;
        ip[0] = 0x45;
        put_be16(ip + 2, BULK_SEND_SIZE);
        ip[BULK_SEND_SIZE - 1] = (uint8_t)i;
        jobs[i] = (struct wg_work){buf, BULK_SEND_SIZE, 0};
    }
    unsigned eligible = wg_bulk_seal_at(jobs, BULK_SEND_COUNT, now);
    for (unsigned i = 0; i < BULK_SEND_COUNT; i++)
        CHECK(!magic_send(peer, jobs[i].buf, jobs[i].n));
    return eligible;
}
static void bulk_send_submit(const struct node_public *peer, uint64_t now)
{
    struct stat st;
    CHECK(!fstat(magic_socket_fd(NETADDR_V4), &st));
    bulk_send_inode = st.st_ino;
    atomic_store(&bulk_send_entered, 0);
    unsigned eligible = bulk_send_seal(peer, now);
    atomic_store(&bulk_send_release, 0);
    CHECK(magic_submit_bulk(eligible));
    while (!atomic_load(&bulk_send_entered))
        sched_yield();
    for (unsigned i = 0; i < BULK_SEND_COUNT; i++)
        memset(magic_tx_slot(i), 0xff, BULK_SEND_SIZE);
}
/* A lent send ends inside the TUN callback, so closing with one outstanding is a bug. */
static void bulk_send_close_aborts(void)
{
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        /* The abort is expected: leave no core file behind. */
        (void)setrlimit(RLIMIT_CORE, &(struct rlimit){0, 0});
        magic_close();
        _exit(0);
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT);
}
static void bulk_send_received(int fd)
{
    for (unsigned i = 0; i < BULK_SEND_COUNT; i++) {
        uint8_t pkt[WG_PACKET_SIZE];
        ssize_t n = recv(fd, pkt, sizeof pkt, MSG_DONTWAIT);
        CHECK(n == BULK_SEND_SIZE + WG_TRANSPORT_SIZE);
        wg_bulk_received(pkt, (size_t)n, BULK_SEND_SIZE, i);
    }
}
/* From now on a pipeline holds leases, as at max on the desktop tier, with nothing in flight. */
static void bulk_send_nothing_held(void)
{
}
static int bulk_send_ready(const struct node_public *peer, const struct netaddr *addr)
{
    (void)peer;
    (void)addr;
    return 1;
}
static void bulk_send_no_key(uint32_t local)
{
    (void)local;
}
static int bulk_send_no_socket(int fd)
{
    (void)fd;
    return 0;
}
static int bulk_send_holding(void)
{
    return 1;
}
static void bulk_send_hold_pipeline(void)
{
    static const struct wg_lease_holder pipeline = {bulk_send_nothing_held, bulk_send_ready,
                                                    bulk_send_no_key, bulk_send_no_socket,
                                                    bulk_send_holding};
    wg_lease_hold(&pipeline);
}
#endif
