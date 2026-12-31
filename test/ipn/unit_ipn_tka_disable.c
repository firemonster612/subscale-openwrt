/* Disabling tailnet lock with the KDF in a child: the change sends control the secret only
 * when it matches; a child that fails, is killed or runs past its timeout fails the change;
 * a sync arriving while the child runs waits for the change; a change whose client went away
 * still ends and frees the lease; a second change is refused. The sync's disablement removes
 * the authority with the right secret and keeps it otherwise. The secret is wiped from .bss.
 * Control's RPCs are answered here and the KDF is a fake that runs in the real child
 * (--wrap: WRAP_unit_ipn_tka_disable in mk/unit.mk, which also sets the child's timeout to
 * 300 ms). */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/bss.h"
#include "../support/loop_drive.h"
#include "../support/scratch.h"
#include "../support/syscall_wrap.h"
#include "../support/wrap.h"
#include "../tka/tka_fixture.h"
#include "base/base64.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "control/control.h"
#include "ipn/ipn_internal.h"
#include "ipn/ipn_tka_internal.h"
#include "ipn_profile_fixture.h"
#include "ipn_tka_fake.h"
#include "netmap/netmap.h"
#include "tka/tka.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

/* What the fake KDF does in the child. */
static enum {
    VALUE,
    FAIL,
    KILL,
    HANG,
    STOP
} mode;
/* The fixture genesis's disablement value is {7}: this secret derives it, others {8}. */
static const char right[] = "the right disablement secret 32B";

int __wrap_tka_disablement_kdf(uint8_t out[32], const uint8_t *secret, size_t n)
{
    if (mode == FAIL)
        return -1;
    if (mode == KILL)
        raise(SIGKILL);
    if (mode == HANG)
        pause();
    if (mode == STOP)
        raise(SIGSTOP);
    memset(out, 0, 32);
    out[0] = n == 32 && !memcmp(secret, right, 32) ? 7 : 8;
    return 0;
}
WRAP_STUB(tka_disablement_kdf);

static int rpc_pending(void)
{
    return pending != NULL;
}
static struct tka_answer *awaited;
static int answered(void)
{
    return awaited->calls > 0;
}
static int authority_gone(void)
{
    return !ipn_tka_active();
}

/* Our profile, logged in, in a scratch state file. */
static void profile(const char *path)
{
    uint8_t node[32];
    memset(node, 9, 32);
    ipn_profile_fixture_write(path, node, NULL);
}

/* Whether the right secret is anywhere in .bss, raw or as the base64 the RPC carried. */
static int secret_in_bss(void)
{
    char text[48];
    base64_encode(text, (const uint8_t *)right, 32);
    return in_bss(right, 32) || in_bss(text, strlen(text));
}

/* A disable change with secret that fails with text once its child ends. */
static void disable_fails(const char *secret, const char *text)
{
    struct tka_answer a = {0};
    char want[160];
    ipn_tka_change(IPN_TKA_DISABLE, secret, strlen(secret), tka_answer_done, &a);
    awaited = &a;
    loop_drive_until(answered, 5000);
    fmt(want, sizeof want, "tailnet-lock disable failed: %s", text);
    CHECK(a.calls == 1 && a.result == IPN_TKA_CHANGE_REJECTED && !strcmp(a.text, want));
    CHECK(!pending && ipn_tka_active());
}

/* The child holds none of the daemon's descriptors: a pipe the daemon closes while the
 * child runs reads EOF at once, not when the child ends 300 ms later. */
static int pipe_end;
static int pipe_closed(void)
{
    char c;
    return read(pipe_end, &c, 1) == 0;
}
static void child_holds_no_fds(void)
{
    int fds[2];
    struct tka_answer a = {0};
    CHECK(!pipe2(fds, O_NONBLOCK));
    mode = HANG;
    uint64_t start = loop_now();
    ipn_tka_change(IPN_TKA_DISABLE, right, 32, tka_answer_done, &a);
    close(fds[1]);
    pipe_end = fds[0];
    loop_drive_until(pipe_closed, 5000);
    CHECK(!a.calls && loop_now() - start < 200);
    close(fds[0]);
    awaited = &a;
    loop_drive_until(answered, 5000);
    CHECK(a.result == IPN_TKA_CHANGE_REJECTED && !pending);
    mode = VALUE;
}

enum {
    KDF_DEADLINE_MS = 300
};

static void finish_kdf(pid_t pid)
{
    siginfo_t info;
    CHECK(!waitid(P_PID, pid, &info, WSTOPPED | WEXITED | WNOWAIT) && info.si_code == CLD_STOPPED);
    CHECK(!kill(pid, SIGCONT));
    CHECK(!waitid(P_PID, pid, &info, WEXITED | WNOWAIT));
    CHECK(info.si_code == CLD_EXITED && !info.si_status);
}

static long test_syscall(long number, const long a[6])
{
    if (number == SYS_pidfd_open && mode == STOP) {
        errno = ENOSYS;
        return -1;
    }
    long result = test_syscall_real(number, a);
    if (number == SYS_waitid && mode == STOP) {
        const siginfo_t *info = (const siginfo_t *)a[2];
        CHECK(!result && !info->si_pid);
        finish_kdf((pid_t)a[1]);
        /* Pause after the kernel reports a live child, so the next watch tick
         * is armed after the deadline is due. */
        CHECK(loop_poll_until(NULL, 0, loop_now() + KDF_DEADLINE_MS) < 0 && errno == ETIMEDOUT);
        mode = VALUE;
    }
    return result;
}

static int kdf_finished(void)
{
    return rpc_pending() || answered();
}

static void completed_at_deadline(void)
{
    struct tka_answer a = {0};
    mode = STOP;
    ipn_tka_change(IPN_TKA_DISABLE, right, 32, tka_answer_done, &a);
    CHECK(!a.calls && !pending);
    awaited = &a;
    loop_drive_until(kdf_finished, 5000);
    CHECK(!a.calls && pending && !strcmp(pending_path, "/machine/tka/disable"));
    answer("/machine/tka/disable", "{}");
    CHECK(a.calls == 1 && a.result == IPN_TKA_CHANGE_DONE);
}

/* The child's failures, each reported and leaving the lease free. */
static void child_failures(void)
{
    struct rlimit before;
    CHECK(!getrlimit(RLIMIT_NOFILE, &before));
    CHECK(!setrlimit(RLIMIT_NOFILE, &(struct rlimit){0, before.rlim_max}));
    disable_fails(right, "disablement KDF: could not start a child process");
    CHECK(!setrlimit(RLIMIT_NOFILE, &before));
    disable_fails("wrong", "incorrect disablement secret");
    child_holds_no_fds();
    mode = FAIL;
    disable_fails(right, "disablement KDF: failed");
    mode = KILL;
    disable_fails(right, "disablement KDF: killed by signal 9");
    mode = HANG;
    disable_fails(right, "disablement KDF: timed out after 300 ms");
    mode = VALUE;
    char long_secret[IPN_TKA_SECRET_MAX + 2];
    memset(long_secret, 'x', sizeof long_secret - 1);
    long_secret[sizeof long_secret - 1] = 0;
    disable_fails(long_secret,
                  "this client's limit on disablement secret size (64 bytes) was exceeded");
}

/* A netmap that needs a sync while the child runs waits for the change; a second change is
 * refused at once. */
static void sync_waits(const char *other)
{
    struct tka_answer a = {0}, again = {0};
    ipn_tka_change(IPN_TKA_DISABLE, right, 32, tka_answer_done, &a);
    publish_peers(other, 1);
    ipn_tka_change(IPN_TKA_SIGN, "{}", 2, tka_answer_done, &again);
    CHECK(again.calls == 1 && again.result == IPN_TKA_CHANGE_FAILED);
    CHECK(!pending);
    loop_drive_until(rpc_pending, 5000);
    CHECK(!strcmp(pending_path, "/machine/tka/disable") && secret_in_bss());
    answer("/machine/tka/disable", "{}");
    CHECK(a.calls == 1 && a.result == IPN_TKA_CHANGE_DONE && !secret_in_bss());
    CHECK_STR(pending_path, "/machine/tka/sync/offer");
}

/* A change whose client went away while its child runs still ends, answering nobody. */
static void client_gone(const char *head)
{
    struct tka_answer a = {0}, next = {0};
    answer_head("/machine/tka/sync/offer", head); /* the sync left from sync_waits */
    ipn_tka_change(IPN_TKA_DISABLE, right, 32, tka_answer_done, &a);
    ipn_tka_change_cancel(&a);
    loop_drive_until(rpc_pending, 5000);
    answer("/machine/tka/disable", "{}");
    CHECK(!a.calls && !pending);
    ipn_tka_change(IPN_TKA_DISABLE, "", 0, tka_answer_done, &next);
    awaited = &next;
    loop_drive_until(answered, 5000);
    CHECK(next.result == IPN_TKA_CHANGE_REJECTED && !secret_in_bss());
}

/* Control turns lock off: a wrong secret keeps the authority and the sync goes on to its
 * offer; the right one removes it. */
static void sync_disablement(void)
{
    char json[128], secret[48];
    static const char off[] = "{\"Node\":{\"ID\":1,\"CapMap\":{\"https://tailscale.com/cap/"
                              "tailnet-lock\":[]}},\"Peers\":[{\"ID\":2}],"
                              "\"TKAInfo\":{\"Disabled\":true}}";
    publish_map(off, strlen(off));
    base64_encode(secret, (const uint8_t *)"wrong secret", 12);
    fmt(json, sizeof json, "{\"DisablementSecret\":\"%s\"}", secret);
    answer("/machine/tka/bootstrap", json);
    loop_drive_until(rpc_pending, 5000);
    CHECK(ipn_tka_active() && !strcmp(pending_path, "/machine/tka/sync/offer"));
    answer("/machine/tka/sync/offer", "{\"Head\":\"\"}"); /* control's head does not parse */

    publish_map(off, strlen(off));
    base64_encode(secret, (const uint8_t *)right, 32);
    fmt(json, sizeof json, "{\"DisablementSecret\":\"%s\"}", secret);
    answer("/machine/tka/bootstrap", json);
    memset(json, 0, sizeof json);
    memset(secret, 0, sizeof secret);
    CHECK(ipn_tka_active());
    loop_drive_until(authority_gone, 5000);
    CHECK(!pending && !secret_in_bss());
    publish_map(off, strlen(off)); /* no longer filtered, nothing to sync */
    CHECK(netmap_first(&fake_map, netmap_state(&fake_map)->peers) && !pending);
}

int main(void)
{
    static struct tka_fixture_aum genesis;
    static struct tka_aum aum;
    char head[TKA_HASH_TEXT], other[TKA_HASH_TEXT];
    struct tka_answer a = {0};
    struct tka_hash hash;
    CHECK(!loop_init());
    tka_fixture_keys();
    char dir[256], path[256];
    scratch_unused_file(dir, path, sizeof path, "unit_ipn_tka_disable");
    profile(path);
    ipn_tka_start();
    tka_fixture_genesis(&genesis, 2);
    tka_fixture_load(&aum, &genesis, &hash);
    tka_hash_text(head, &hash);
    memset(other, 'A', TKA_HASH_TEXT - 1);
    other[TKA_HASH_TEXT - 1] = 0;

    ipn_tka_change(IPN_TKA_DISABLE, right, 32, tka_answer_done, &a); /* no authority yet */
    CHECK(a.calls == 1 && a.result == IPN_TKA_CHANGE_REJECTED &&
          !strcmp(a.text, "tailnet-lock disable failed: tailnet-lock is not active"));
    publish_peers(head, 1);
    answer_bootstrap(&genesis);
    answer_head("/machine/tka/sync/offer", head);
    CHECK(ipn_tka_active() && !pending);

    child_failures();
    completed_at_deadline();
    sync_waits(other);
    client_gone(head);
    sync_disablement();
    scratch_remove(dir);
    return 0;
}
