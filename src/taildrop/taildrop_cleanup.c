/* Expire interrupted uploads using their filesystem timestamps and the IPN state marker.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/lit.h"
#include "base/loop.h"
#include "taildrop/taildrop.h"
#include "taildrop/taildrop_internal.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

enum {
    PARTIAL_LIFETIME_MS = 60 * 60 * 1000,
    CLEANUP_SCAN_BATCH = 64
};
static const char received_key[] = "_taildrop-received";
static void scan(struct loop_timer *timer);
static struct {
    struct loop_timer timer;
    DIR *scan;
    uint64_t cold_until, next;
    int inbox;
    const char *(*read_state)(const char *, size_t *);
    int (*write_state)(const char *, const char *, size_t);
} taildrop_cleanup = {.timer.cb = scan, .inbox = -1};

void taildrop_set_state(const char *(*read)(const char *, size_t *),
                        int (*write)(const char *, const char *, size_t))
{
    taildrop_cleanup.read_state = read;
    taildrop_cleanup.write_state = write;
}

static int received(void)
{
    size_t len;
    return taildrop_cleanup.read_state && taildrop_cleanup.read_state(received_key, &len) && len;
}

void taildrop_cleanup_mark_received(void)
{
    if (taildrop_cleanup.write_state && !received())
        taildrop_cleanup.write_state(received_key, LIT("\1"));
}

void taildrop_cleanup_inbox(int fd)
{
    loop_timer_stop(&taildrop_cleanup.timer);
    if (taildrop_cleanup.scan)
        closedir(taildrop_cleanup.scan);
    taildrop_cleanup.scan = NULL;
    taildrop_cleanup.inbox = fd;
    taildrop_cleanup.cold_until = 0;
    if (fd >= 0 && received()) {
        /* On cold start v1.104.7 gives existing partials a fresh hour. */
        taildrop_cleanup.cold_until = loop_now() + PARTIAL_LIFETIME_MS;
        loop_timer_set(&taildrop_cleanup.timer, 0);
    }
}

static void schedule(uint64_t when)
{
    if (!taildrop_cleanup.next || when < taildrop_cleanup.next)
        taildrop_cleanup.next = when;
}

static uint64_t partial_deadline(struct timespec modified, uint64_t now)
{
    struct timespec wall = loop_wall_clock();
    int64_t seconds = wall.tv_sec - modified.tv_sec;
    if (seconds < 0)
        return now + PARTIAL_LIFETIME_MS;
    int64_t left = seconds > PARTIAL_LIFETIME_MS / 1000 ? 0
                                                        : PARTIAL_LIFETIME_MS - seconds * 1000 +
            (modified.tv_nsec - wall.tv_nsec + 999999) / 1000000;
    uint64_t due = left > 0 ? now + (uint64_t)left : now;
    return due < taildrop_cleanup.cold_until ? taildrop_cleanup.cold_until : due;
}

void taildrop_cleanup_interrupted(int fd, int current_inbox, struct timespec first_interruption)
{
    if (first_interruption.tv_nsec == UTIME_NOW)
        first_interruption = loop_wall_clock();
    const struct timespec times[] = {{.tv_nsec = UTIME_OMIT}, first_interruption};
    (void)futimens(fd, times);
    if (!current_inbox)
        return;
    uint64_t now = loop_now(), when = partial_deadline(first_interruption, now);
    if (taildrop_cleanup.scan)
        schedule(when);
    else if (!taildrop_cleanup.timer.when || taildrop_cleanup.timer.when > when)
        loop_timer_set(&taildrop_cleanup.timer, when - now);
}

static int removed(const char *name)
{
    return !unlinkat(taildrop_cleanup.inbox, name, 0) || errno == ENOENT;
}

static void expire_entry(const char *name, uint64_t now)
{
    size_t n = strlen(name);
    int partial = n >= sizeof TAILDROP_PARTIAL_SUFFIX - 1 &&
        !strcmp(name + n - (sizeof TAILDROP_PARTIAL_SUFFIX - 1), TAILDROP_PARTIAL_SUFFIX);
    int deleted = n > sizeof TAILDROP_DELETED_SUFFIX - 1 &&
        !strcmp(name + n - (sizeof TAILDROP_DELETED_SUFFIX - 1), TAILDROP_DELETED_SUFFIX);
    struct stat st;
    if ((!partial && !deleted) || fstatat(taildrop_cleanup.inbox, name, &st, AT_SYMLINK_NOFOLLOW) ||
        !S_ISREG(st.st_mode))
        return;
    if (deleted) {
        char original[TAILDROP_NAME_SIZE];
        size_t len = n - (sizeof TAILDROP_DELETED_SUFFIX - 1);
        memcpy(original, name, len);
        original[len] = 0;
        if (removed(original) && removed(name))
            return;
    } else {
        if (taildrop_partial_active(name))
            return;
        uint64_t due = partial_deadline(st.st_mtim, now);
        if (due > now) {
            schedule(due);
            return;
        }
        if (removed(name))
            return;
    }
    schedule(now + PARTIAL_LIFETIME_MS);
}

static void scan(struct loop_timer *timer)
{
    if (!taildrop_cleanup.scan) {
        taildrop_cleanup.next = 0;
        int fd = openat(taildrop_cleanup.inbox, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (fd >= 0) {
            taildrop_cleanup.scan = fdopendir(fd);
            if (!taildrop_cleanup.scan)
                close(fd);
        }
        if (!taildrop_cleanup.scan) {
            loop_timer_set(timer, PARTIAL_LIFETIME_MS);
            return;
        }
    }
    uint64_t now = loop_now();
    for (unsigned i = 0; i < CLEANUP_SCAN_BATCH; i++) {
        const struct dirent *entry = readdir(taildrop_cleanup.scan);
        if (!entry) {
            closedir(taildrop_cleanup.scan);
            taildrop_cleanup.scan = NULL;
            uint64_t next = taildrop_cleanup.next;
            if (next)
                loop_timer_set(timer, next > now ? next - now : 1);
            else
                loop_timer_stop(timer);
            return;
        }
        expire_entry(entry->d_name, now);
    }
    loop_timer_set(timer, 1);
}
