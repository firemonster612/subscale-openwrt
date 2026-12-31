/* Keep one loopback WebDAV file server running per saved share owner.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "drive/drive_supervisor.h"
#include "base/go_errno.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/loop_child.h"
#include "drive/drive_internal.h"
#include "drive/drive_launch.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_value.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/limits.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

enum {
    DRIVE_OWNER_LIMIT = 8,
    DRIVE_SUDO_PROBE_MS = 3000,
    DRIVE_SU_PROBE_MS = 3000,
    DRIVE_STARTUP_MS = 3000,
    DRIVE_RESTART_MAX_MS = 30000,
    DRIVE_SERVER_LINE = DRIVE_TOKEN_LEN + sizeof "|127.0.0.1:65535"
};

enum drive_supervisor_phase {
    DRIVE_RETRY, /* no process, timer armed */
    DRIVE_CHECK_SUDO,
    DRIVE_CHECK_SU,
    DRIVE_SERVING, /* child watched, endpoint available once its first line arrives */
    DRIVE_FAILED,  /* child watched until it exits, then retry */
    DRIVE_RETIRING /* old configuration, reuse this slot after reap */
};

struct drive_owner {
    struct loop_child child;
    struct loop_fd output;
    struct loop_timer timer;
    uint64_t last_failure;
    unsigned delay;
    uint16_t who;
    enum drive_supervisor_phase phase;
    uint8_t line_used, ready;
    char endpoint[DRIVE_SERVER_LINE];
};

static const char deleted_suffix[] = " (deleted)";

static struct drive_supervisor {
    char executable[PATH_MAX + sizeof deleted_suffix - 1];
    char strings[IPN_DRIVE_SHARES_CAP];
    struct drive_owner owners[DRIVE_OWNER_LIMIT];
    struct drive_share_argv {
        uint16_t name, path;
        uint8_t owner;
    } shares[DRIVE_SHARE_LIMIT];
    unsigned owner_count, share_count;
} drive_supervisor;

static void ready(struct loop_fd *fd, uint32_t events);
static void exited(struct loop_fd *fd, uint32_t events);
static void tick(struct loop_timer *timer);

static const char *owner_name(const struct drive_owner *owner)
{
    return drive_supervisor.strings + owner->who;
}

static void forget_endpoint(struct drive_owner *owner)
{
    loop_close(&owner->output);
    owner->ready = owner->line_used = 0;
    owner->endpoint[0] = 0;
}

static void kill_child(struct drive_owner *owner)
{
    pid_t pid = loop_child_pid(&owner->child);
    if (pid && kill(-pid, SIGKILL))
        (void)kill(pid, SIGKILL);
}

static void retry(struct drive_owner *owner)
{
    forget_endpoint(owner);
    uint64_t now = loop_now();
    unsigned delay =
        owner->delay && now - owner->last_failure < DRIVE_RESTART_MAX_MS ? 2 * owner->delay : 2;
    owner->last_failure = now;
    owner->delay = delay > DRIVE_RESTART_MAX_MS ? DRIVE_RESTART_MAX_MS : delay;
    owner->phase = DRIVE_RETRY;
    loop_timer_set(&owner->timer, owner->delay);
}

static int nonblocking_pipe(int fds[2])
{
    if (pipe2(fds, O_CLOEXEC))
        return -1;
    if (fcntl(fds[0], F_SETFL, O_NONBLOCK) != -1)
        return 0;
    close(fds[0]);
    close(fds[1]);
    return -1;
}

static void serve(struct drive_owner *owner, enum drive_launch_method method)
{
    const char *args[2 * DRIVE_SHARE_LIMIT + 3] = {drive_supervisor.executable, "serve-taildrive"};
    size_t n = 2;
    for (unsigned i = 0; i < drive_supervisor.share_count; i++) {
        const struct drive_share_argv *share = &drive_supervisor.shares[i];
        if (share->owner >= drive_supervisor.owner_count ||
            &drive_supervisor.owners[share->owner] != owner)
            continue;
        args[n++] = drive_supervisor.strings + share->name;
        args[n++] = drive_supervisor.strings + share->path;
    }
    int fds[2];
    if (nonblocking_pipe(fds)) {
        retry(owner);
        return;
    }
    pid_t pid;
    int err = drive_launch(method, owner_name(owner), args, fds[1], &pid);
    close(fds[1]);
    if (err) {
        close(fds[0]);
        log_printf("taildrive: starting file server for %s: %s", owner_name(owner),
                   go_errno_text(err));
        retry(owner);
        return;
    }
    owner->output = (struct loop_fd){.fd = fds[0], .events = EPOLLIN, .cb = ready};
    int added = loop_add(&owner->output);
    err = errno;
    owner->phase = DRIVE_SERVING;
    loop_child_watch(&owner->child, pid, exited);
    if (!added) {
        loop_timer_set(&owner->timer, DRIVE_STARTUP_MS);
        return;
    }
    log_printf("taildrive: watching file server for %s: %s", owner_name(owner), go_errno_text(err));
    forget_endpoint(owner);
    kill_child(owner);
}

static void probe(struct drive_owner *owner, enum drive_launch_method method)
{
    const char *args[] = {drive_supervisor.executable, NULL};
    pid_t pid;
    if (!drive_launch(method, owner_name(owner), args, -1, &pid)) {
        owner->phase = method == DRIVE_SUDO ? DRIVE_CHECK_SUDO : DRIVE_CHECK_SU;
        loop_child_watch(&owner->child, pid, exited);
        loop_timer_set(&owner->timer,
                       method == DRIVE_SUDO ? DRIVE_SUDO_PROBE_MS : DRIVE_SU_PROBE_MS);
    } else if (method == DRIVE_SUDO)
        probe(owner, DRIVE_SU);
    else
        serve(owner, DRIVE_SELF);
}

static void exited(struct loop_fd *fd, uint32_t events)
{
    (void)events;
    struct loop_child *child = container_of(fd, struct loop_child, readiness);
    struct drive_owner *owner = container_of(child, struct drive_owner, child);
    int status = loop_child_reap_watch(child, NULL);
    loop_timer_stop(&owner->timer);
    switch (owner->phase) {
    case DRIVE_RETIRING:
        if (owner < drive_supervisor.owners + drive_supervisor.owner_count)
            probe(owner, DRIVE_SUDO);
        break;
    case DRIVE_CHECK_SUDO:
        if (!status)
            serve(owner, DRIVE_SUDO);
        else
            probe(owner, DRIVE_SU);
        break;
    case DRIVE_CHECK_SU:
        serve(owner, status ? DRIVE_SELF : DRIVE_SU);
        break;
    default:
        retry(owner);
    }
}

static void tick(struct loop_timer *timer)
{
    struct drive_owner *owner = container_of(timer, struct drive_owner, timer);
    if (owner->phase == DRIVE_RETRY) {
        probe(owner, DRIVE_SUDO);
        return;
    }
    if (loop_child_check(&owner->child))
        return;
    if (owner->phase == DRIVE_CHECK_SU) {
        log_printf("taildrive: su probe timed out for %s", owner_name(owner));
        owner->phase = DRIVE_FAILED;
    } else if (owner->phase == DRIVE_SERVING) {
        log_printf("taildrive: file server startup timed out for %s", owner_name(owner));
        forget_endpoint(owner);
    }
    kill_child(owner);
}

static void ready(struct loop_fd *fd, uint32_t events)
{
    (void)events;
    struct drive_owner *owner = container_of(fd, struct drive_owner, output);
    if (owner->ready) {
        char extra[256];
        ssize_t n = read(fd->fd, extra, sizeof extra);
        if (n <= 0 && !(n < 0 && (errno == EINTR || errno == EAGAIN)))
            forget_endpoint(owner);
        return;
    }
    int result = drive_launch_read_endpoint(fd->fd, owner->endpoint, sizeof owner->endpoint,
                                            &owner->line_used);
    if (!result)
        return;
    loop_timer_stop(&owner->timer);
    if (result > 0) {
        owner->ready = 1;
        return;
    }
    log_printf("taildrive: invalid file server address for %s", owner_name(owner));
    forget_endpoint(owner);
    kill_child(owner);
}

static int field(const char *item, size_t len, const char *key, char *out, size_t cap)
{
    size_t n, used;
    const char *value = json_value_member(item, len, key, &n);
    if (!cap)
        return -1;
    out[0] = 0;
    if (!value || json_value_is_null(value, n))
        return 0;
    return json_value_string_n(value, n, out, cap, &used) || memchr(out, 0, used) ? -1 : 0;
}

static unsigned find_owner(const char *who)
{
    unsigned i = 0;
    while (i < drive_supervisor.owner_count &&
           strcmp(who, owner_name(&drive_supervisor.owners[i])) != 0)
        i++;
    return i;
}

static size_t save_share(const char *item, size_t len, size_t used)
{
    char *strings = drive_supervisor.strings;
    size_t path, who;
    if (field(item, len, "name", strings + used, sizeof drive_supervisor.strings - used) ||
        !strings[used])
        return used;
    path = used + strlen(strings + used) + 1;
    if (field(item, len, "path", strings + path, sizeof drive_supervisor.strings - path) ||
        !strings[path])
        return used;
    who = path + strlen(strings + path) + 1;
    if (field(item, len, "who", strings + who, sizeof drive_supervisor.strings - who))
        return used;
    unsigned owner = find_owner(strings + who);
    if (owner == DRIVE_OWNER_LIMIT) {
        log_printf("taildrive: file server owner limit (%u)", (unsigned)DRIVE_OWNER_LIMIT);
    }
    drive_supervisor.shares[drive_supervisor.share_count++] = (struct drive_share_argv){
        .name = (uint16_t)used, .path = (uint16_t)path, .owner = (uint8_t)owner};
    if (owner != drive_supervisor.owner_count || owner == DRIVE_OWNER_LIMIT)
        return who;
    struct drive_owner *slot = &drive_supervisor.owners[drive_supervisor.owner_count++];
    slot->who = (uint16_t)who;
    slot->delay = 0;
    slot->output.fd = -1;
    slot->timer.cb = tick;
    return who + strlen(strings + who) + 1;
}

void drive_supervisor_set_shares(const char *shares)
{
    unsigned owners = drive_supervisor.owner_count;
    for (unsigned i = 0; i < owners; i++) {
        struct drive_owner *owner = &drive_supervisor.owners[i];
        loop_timer_stop(&owner->timer);
        forget_endpoint(owner);
        owner->phase = DRIVE_RETIRING;
        kill_child(owner);
    }
    if (owners)
        drive_supervisor.owner_count = drive_supervisor.share_count = 0;
    if (!shares || *shares != '[')
        return;
    char *exe = drive_supervisor.executable;
    ssize_t size = readlink("/proc/self/exe", exe, sizeof drive_supervisor.executable);
    if (size < 0 || (size_t)size >= sizeof drive_supervisor.executable) {
        log_printf("taildrive: unable to resolve the daemon executable");
        return;
    }
    size_t suffix_len = sizeof deleted_suffix - 1;
    if ((size_t)size >= suffix_len && !memcmp(exe + size - suffix_len, deleted_suffix, suffix_len))
        size -= (ssize_t)suffix_len;
    if (size >= PATH_MAX) {
        log_printf("taildrive: daemon executable path too long");
        return;
    }
    exe[size] = 0;
    size_t total = strlen(shares), cursor = 0, len, used = 0;
    const char *item;
    while (drive_supervisor.share_count < DRIVE_SHARE_LIMIT &&
           (item = json_value_item(shares, total, &cursor, &len)))
        used = save_share(item, len, used);
    for (unsigned i = 0; i < drive_supervisor.owner_count; i++) {
        struct drive_owner *owner = &drive_supervisor.owners[i];
        if (!loop_child_pid(&owner->child))
            probe(owner, DRIVE_SUDO);
    }
}

const char *drive_supervisor_share(unsigned index)
{
    return index < drive_supervisor.share_count
        ? drive_supervisor.strings + drive_supervisor.shares[index].name
        : NULL;
}

const char *drive_supervisor_endpoint(const char *name)
{
    const char *candidate;
    for (unsigned i = 0; (candidate = drive_supervisor_share(i)); i++) {
        const struct drive_share_argv *share = &drive_supervisor.shares[i];
        if (strcmp(candidate, name) != 0)
            continue;
        if (share->owner >= drive_supervisor.owner_count)
            return "";
        const struct drive_owner *owner = &drive_supervisor.owners[share->owner];
        return owner->ready ? owner->endpoint : "";
    }
    return NULL;
}
