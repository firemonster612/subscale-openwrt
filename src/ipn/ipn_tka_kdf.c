/* tka.DisablementKDF for the daemon, in a forked child: its 16 MiB never counts against the
 * daemon's memory and the event loop keeps running. The child computes the 32-byte value,
 * writes it to a pipe and exits. The loop reaps it, and a timer kills it when it
 * runs too long. The caller holds the control RPC helper's lease until done runs, so one
 * child runs at a time and no sync interleaves. */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/loop_child.h"
#include "base/proc.h"
#include "crypto/crypto.h"
#include "ipn/ipn_tka_internal.h"
#include "tka/tka.h"
#include <fcntl.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h> // IWYU pragma: keep (struct rusage on glibc)
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef IPN_TKA_KDF_TIMEOUT_MS
#define IPN_TKA_KDF_TIMEOUT_MS 30000 /* about a second on the device */
#endif

/* The running child: its pid (0 for none), the pipe's read end, and whether the timer
 * killed it. */
static struct {
    struct loop_child child;
    int fd;
    uint8_t timed_out;
    ipn_tka_kdf_done *done;
    struct loop_timer timer;
} ipn_tka_kdf_child;

/* In the child: the value to the pipe, then exit; the secret and value are wiped first. */
static _Noreturn void run_child(int fd, const uint8_t *secret, size_t n)
{
    uint8_t out[32];
    proc_close_inherited(fd); /* the daemon's closes must reach its peers now */
    /* The daemon's exit ends it too. */
    // NOLINTNEXTLINE(misc-include-cleaner) -- sys/prctl.h provides this on musl.
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    int rc = tka_disablement_kdf(out, secret, n);
    crypto_wipe((void *)secret, n); /* this process's copy of the caller's buffer */
    ssize_t w = rc ? -1 : write(fd, out, sizeof out);
    crypto_wipe(out, sizeof out);
    _exit(w == (ssize_t)sizeof out ? 0 : 1);
}

/* Why a reaped child gave no value; NULL when it did and out holds it. */
static const char *outcome(int status, uint8_t out[32])
{
    static char why[64];
    ssize_t got = read(ipn_tka_kdf_child.fd, out, 32);
    if (ipn_tka_kdf_child.timed_out)
        fmt(why, sizeof why, "timed out after %d ms", IPN_TKA_KDF_TIMEOUT_MS);
    else if (WIFSIGNALED(status))
        fmt(why, sizeof why, "killed by signal %d", WTERMSIG(status));
    else if (status < 0 || !WIFEXITED(status) || WEXITSTATUS(status) || got != 32)
        fmt(why, sizeof why, "failed");
    else
        return NULL;
    return why;
}

static void reaped(struct loop_fd *f, uint32_t events)
{
    (void)events;
    struct loop_child *child = container_of(f, struct loop_child, readiness);
    struct rusage usage;
    int status = loop_child_reap_watch(child, &usage);
    uint8_t out[32];
    loop_timer_stop(&ipn_tka_kdf_child.timer);
    const char *why = outcome(status, out);
    if (status >= 0)
        log_printf("[v1] tka: disablement KDF child ended (peak %ld KiB)", usage.ru_maxrss);
    close(ipn_tka_kdf_child.fd);
    ipn_tka_kdf_done *done = ipn_tka_kdf_child.done;
    ipn_tka_kdf_child.done = NULL;
    done(why ? NULL : out, why);
    crypto_wipe(out, sizeof out);
}

static void expired(struct loop_timer *t)
{
    (void)t;
    if (!loop_child_expire(&ipn_tka_kdf_child.child))
        ipn_tka_kdf_child.timed_out = 1;
}

int ipn_tka_kdf(const uint8_t *secret, size_t n, ipn_tka_kdf_done *done)
{
    int pipe_fds[2];
    if (loop_child_pid(&ipn_tka_kdf_child.child))
        abort(); /* the lease lets one holder at a time start a child */
    if (pipe2(pipe_fds, O_CLOEXEC | O_NONBLOCK))
        return -1;
    pid_t pid = fork();
    if (!pid)
        run_child(pipe_fds[1], secret, n);
    close(pipe_fds[1]);
    if (pid < 0) {
        close(pipe_fds[0]);
        return -1;
    }
    loop_child_watch(&ipn_tka_kdf_child.child, pid, reaped);
    ipn_tka_kdf_child.fd = pipe_fds[0];
    ipn_tka_kdf_child.timed_out = 0;
    ipn_tka_kdf_child.done = done;
    ipn_tka_kdf_child.timer.cb = expired;
    loop_timer_set(&ipn_tka_kdf_child.timer, IPN_TKA_KDF_TIMEOUT_MS);
    return 0;
}
void ipn_tka_kdf_stop(void)
{
    if (!loop_child_pid(&ipn_tka_kdf_child.child))
        return;
    loop_timer_stop(&ipn_tka_kdf_child.timer);
    loop_child_cancel(&ipn_tka_kdf_child.child);
    close(ipn_tka_kdf_child.fd);
    ipn_tka_kdf_child.done = NULL;
}
