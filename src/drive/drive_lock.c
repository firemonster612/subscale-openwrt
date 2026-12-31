/* Hold WebDAV locks while requests mutate a share.
 * Copyright 2014 The Go Authors. All rights reserved.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "drive/drive_lock.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/parse.h"
#include "drive/drive_internal.h"
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#ifdef __GLIBC__
#include <bits/pthreadtypes.h>
#endif

enum {
    DRIVE_TEMP_LOCKS = 2 * DRIVE_WORKERS
};

struct drive_temp_lock {
    unsigned share;
    char path[DRIVE_PATH_MAX + 1];
};

struct drive_lock {
    unsigned share;
    int held;
    uint64_t expiry;
    struct drive_lock_details details;
};

static pthread_mutex_t drive_lock_mu = PTHREAD_MUTEX_INITIALIZER;
static struct drive_temp_lock drive_temp_locks[DRIVE_TEMP_LOCKS];
static struct drive_lock drive_locks[DRIVE_LOCK_MAX];
static uint64_t *drive_lock_generations;

void drive_lock_init(uint64_t *generations, unsigned count, uint64_t seed)
{
    for (unsigned i = 0; i < count; i++)
        generations[i] = seed;
    if (drive_lock_generations) {
        for (unsigned i = 0; i < DRIVE_TEMP_LOCKS; i++)
            drive_temp_locks[i].share = 0;
        for (unsigned i = 0; i < DRIVE_LOCK_MAX; i++)
            drive_locks[i].share = 0;
    }
    drive_lock_generations = generations;
}

uint64_t drive_lock_token(const char *s, size_t len)
{
    uint64_t token;
    return !len || *s == '0' || parse_u64(s, len, 10, &token) ? 0 : token;
}

/* The reference keeps Infinite and long locks until UNLOCK, so eight of them would fill the
 * table for good. Here they lapse after DRIVE_LOCK_LIFETIME_MAX. A longer Second-N reports the
 * clamped timeout; Infinite still reports Second-0, as the reference does. */
static int64_t granted(int64_t seconds)
{
    return seconds > DRIVE_LOCK_LIFETIME_MAX ? DRIVE_LOCK_LIFETIME_MAX : seconds;
}

static uint64_t expiry(uint64_t now, int64_t seconds)
{
    uint64_t lifetime = seconds < 0 ? DRIVE_LOCK_LIFETIME_MAX : (uint64_t)seconds;
    return now + lifetime * UINT64_C(1000000000);
}

static void expire(uint64_t now)
{
    for (unsigned i = 0; i < DRIVE_LOCK_MAX; i++) {
        struct drive_lock *lock = &drive_locks[i];
        if (lock->share && !lock->held && lock->expiry <= now)
            lock->share = 0;
    }
}

static int descendant(const char *parent, const char *path)
{
    size_t n = strlen(parent);
    return (n == 1 && path[1]) || (!strncmp(parent, path, n) && path[n] == '/');
}

static int covers(const struct drive_lock_details *d, const char *path)
{
    return !strcmp(d->path, path) || (!d->zero_depth && descendant(d->path, path));
}

static int conflicts(unsigned share, const char *path, int zero_depth)
{
    for (unsigned i = 0; i < DRIVE_TEMP_LOCKS; i++) {
        const struct drive_temp_lock *lock = &drive_temp_locks[i];
        if (lock->share == share &&
            (!strcmp(lock->path, path) || (!zero_depth && descendant(path, lock->path))))
            return 1;
    }
    for (unsigned i = 0; i < DRIVE_LOCK_MAX; i++) {
        const struct drive_lock *lock = &drive_locks[i];
        if (lock->share == share &&
            (covers(&lock->details, path) || (!zero_depth && descendant(path, lock->details.path))))
            return 1;
    }
    return 0;
}

static struct drive_lock *by_token(unsigned share, uint64_t token)
{
    if (!token)
        return NULL;
    for (unsigned i = 0; i < DRIVE_LOCK_MAX; i++)
        if (drive_locks[i].share == share && drive_locks[i].details.token == token)
            return &drive_locks[i];
    return NULL;
}

unsigned drive_lock_create(unsigned share, uint64_t now, struct drive_lock_details *details)
{
    pthread_mutex_lock(&drive_lock_mu);
    expire(now);
    unsigned status = 507;
    if (conflicts(share, details->path, details->zero_depth)) {
        status = 423;
    } else {
        for (unsigned i = 0; i < DRIVE_LOCK_MAX; i++) {
            struct drive_lock *lock = &drive_locks[i];
            if (lock->share)
                continue;
            details->token = ++drive_lock_generations[share - 1];
            details->seconds = granted(details->seconds);
            lock->share = share;
            lock->held = 0;
            lock->expiry = expiry(now, details->seconds);
            lock->details = *details;
            status = 0;
            break;
        }
    }
    pthread_mutex_unlock(&drive_lock_mu);
    return status;
}

unsigned drive_lock_refresh(unsigned share, uint64_t now, struct drive_lock_details *details)
{
    pthread_mutex_lock(&drive_lock_mu);
    expire(now);
    struct drive_lock *lock = by_token(share, details->token);
    unsigned status = lock ? 500 : 412;
    if (lock && !lock->held) {
        lock->expiry = expiry(now, details->seconds);
        lock->details.seconds = granted(details->seconds);
        *details = lock->details;
        status = 0;
    }
    pthread_mutex_unlock(&drive_lock_mu);
    return status;
}

unsigned drive_lock_remove(unsigned share, uint64_t now, uint64_t token)
{
    pthread_mutex_lock(&drive_lock_mu);
    expire(now);
    struct drive_lock *lock = by_token(share, token);
    unsigned status = lock ? 423 : 409;
    if (lock && !lock->held) {
        lock->share = 0;
        status = 204;
    }
    pthread_mutex_unlock(&drive_lock_mu);
    return status;
}

static unsigned reserve(unsigned share, const char *path, struct drive_temp_lock **slot)
{
    if (!path)
        return 0;
    if (conflicts(share, path, 1))
        return 423;
    for (unsigned i = 0; i < DRIVE_TEMP_LOCKS; i++) {
        struct drive_temp_lock *lock = &drive_temp_locks[i];
        if (!lock->share) {
            lock->share = share;
            fmt_copy(lock->path, sizeof lock->path, path);
            *slot = lock;
            ++drive_lock_generations[share - 1];
            return 0;
        }
    }
    return 507;
}

static int confirm_paths(unsigned share, struct drive_if *it, const char *dst,
                         struct drive_lock *matched[2])
{
    const char *paths[] = {it->resource, dst};
    int held = 0;
    uint64_t token;
    while (drive_if_next_token(it, &token)) {
        struct drive_lock *lock = by_token(share, token);
        if (!lock)
            continue;
        if (lock->held) {
            held = 1;
            continue;
        }
        for (unsigned i = 0; i < 2; i++)
            if (paths[i] && *paths[i] && !matched[i] && covers(&lock->details, paths[i]))
                matched[i] = lock;
    }
    for (unsigned i = 0; i < 2; i++)
        if (paths[i] && *paths[i] && !matched[i] && (held || conflicts(share, paths[i], 1)))
            return 0;
    return 1;
}

static unsigned confirm_if(struct drive_request *r, const char *header, const char *src,
                           const char *dst)
{
    struct drive_if *it = &r->if_cursor;
    drive_if_start(it, header, src);
    struct drive_lock *matched[2] = {NULL, NULL};
    int match = 0, rc;
    while ((rc = drive_if_next(it)) > 0) {
        if (match || !it->in_share)
            continue;
        matched[0] = matched[1] = NULL;
        match = confirm_paths(r->share, it, dst, matched);
    }
    if (rc)
        return 400;
    if (!match)
        return 412;
    r->held_locks[0] = matched[0];
    r->held_locks[1] = matched[0] == matched[1] ? NULL : matched[1];
    for (unsigned i = 0; i < 2; i++)
        if (r->held_locks[i])
            r->held_locks[i]->held = 1;
    return 0;
}

unsigned drive_lock_request(struct drive_request *r, const char *src, const char *dst)
{
    const char *header = drive_header(r, DRIVE_IF);
    uint64_t now = loop_now_ns();
    pthread_mutex_lock(&drive_lock_mu);
    expire(now);
    unsigned status;
    if (*header) {
        status = confirm_if(r, header, src, dst);
    } else {
        status = reserve(r->share, src, &r->temp_locks[0]);
        if (!status)
            status = reserve(r->share, dst, &r->temp_locks[1]);
        if (status && r->temp_locks[0]) {
            r->temp_locks[0]->share = 0;
            r->temp_locks[0] = NULL;
        }
    }
    pthread_mutex_unlock(&drive_lock_mu);
    return status;
}

void drive_unlock_request(struct drive_request *r)
{
    if (!r->temp_locks[0] && !r->temp_locks[1] && !r->held_locks[0] && !r->held_locks[1])
        return;
    pthread_mutex_lock(&drive_lock_mu);
    for (unsigned i = 0; i < 2; i++) {
        if (r->held_locks[i]) {
            r->held_locks[i]->held = 0;
            r->held_locks[i] = NULL;
        }
        if (r->temp_locks[i]) {
            r->temp_locks[i]->share = 0;
            r->temp_locks[i] = NULL;
        }
    }
    pthread_mutex_unlock(&drive_lock_mu);
}
