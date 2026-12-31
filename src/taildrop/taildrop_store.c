#define _GNU_SOURCE
/* Receive and finalize files in the logged-in user's private Taildrop inbox.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/fs.h"
#include "base/go_errno.h"
#include "base/lifecycle.h"
#include "base/loop.h"
#include "proto/json_write.h"
#include "taildrop/taildrop.h"
#include "taildrop/taildrop_internal.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

/* An upload slot's lifecycle; upload_enter is the only writer. FINALIZING looks for a free
 * name, and COMPARING reads a file already under the name against the upload's bytes. */
enum taildrop_upload_phase {
    TAILDROP_UPLOAD_FREE,
    TAILDROP_UPLOAD_WRITING,
    TAILDROP_UPLOAD_FINALIZING,
    TAILDROP_UPLOAD_COMPARING
};
/* Each phase's legal next phases. Every live phase may end in FREE. */
static const uint16_t upload_successors[] = {
    [TAILDROP_UPLOAD_FREE] = TO(TAILDROP_UPLOAD_WRITING),
    [TAILDROP_UPLOAD_WRITING] = TO(TAILDROP_UPLOAD_FINALIZING) | TO(TAILDROP_UPLOAD_FREE),
    [TAILDROP_UPLOAD_FINALIZING] = TO(TAILDROP_UPLOAD_COMPARING) | TO(TAILDROP_UPLOAD_FREE),
    /* Compared, the name is taken or the file changed: look again, or done. */
    [TAILDROP_UPLOAD_COMPARING] = TO(TAILDROP_UPLOAD_FINALIZING) | TO(TAILDROP_UPLOAD_FREE),
};
enum {
    /* Names finalize tries, as fileops_fs.go's maxRetries. */
    TAILDROP_NAME_ATTEMPTS = 10
};
enum taildrop_compare_result {
    TAILDROP_COMPARE_ERROR = -1,
    TAILDROP_COMPARE_DIFFERENT = 0,
    TAILDROP_COMPARE_SAME = 1,
    TAILDROP_COMPARE_PENDING = 2
};

/* A slot's descriptors are open in every phase but FREE, except existing, which is open
 * only while COMPARING. */
struct taildrop_upload {
    /* The partial file: open for writing while WRITING, then reopened to be read. */
    int fd;
    /* The inbox directory, held so a reconfig cannot move the upload. */
    int dir;
    int64_t offset;
    int64_t declared_size;
    struct timespec started;
    struct timespec first_interruption;
    /* The file already under name, which COMPARING reads. */
    int existing;
    enum taildrop_upload_phase phase;
    uint8_t attempt;
    uint8_t done;
    uint16_t name_len;
    unsigned generation;
    char name[TAILDROP_NAME_SIZE], partial[TAILDROP_NAME_SIZE];
    uint8_t buffer[TAILDROP_BUFFER_SIZE];
};
static struct taildrop_upload taildrop_uploads[TAILDROP_INCOMING_MAX];
/* The state directory's root, and the logged-in user's inbox under it with its open
 * descriptor, -1 while there is none. */
static char taildrop_varroot[256], taildrop_inbox[768];
static int taildrop_inbox_fd = -1;
static unsigned taildrop_inbox_generation;
/* This manager's receive counter, as HasFilesWaiting's negative cache. */
static int taildrop_maybe_waiting;
static void (*taildrop_notify)(void);

void taildrop_set_notify(void (*notify)(void))
{
    taildrop_notify = notify;
}

static void upload_enter(struct taildrop_upload *u, enum taildrop_upload_phase next)
{
    lifecycle_check(upload_successors, u->phase, next);
    u->phase = next;
}

int taildrop_has_storage(void)
{
    return taildrop_inbox_fd >= 0;
}
int taildrop_inbox_dir(void)
{
    return taildrop_inbox_fd;
}

void taildrop_init(const char *statedir, const char *state)
{
    taildrop_cleanup_inbox(-1);
    if (taildrop_inbox_fd >= 0)
        close(taildrop_inbox_fd);
    taildrop_inbox_fd = -1;
    taildrop_maybe_waiting = 0;
    taildrop_inbox_generation++;
    taildrop_inbox[0] = taildrop_varroot[0] = 0;
    if (strlen(statedir) >= sizeof taildrop_varroot || strlen(state) >= sizeof taildrop_varroot)
        return;
    if (*statedir)
        fmt_copy(taildrop_varroot, sizeof taildrop_varroot, statedir);
    else if (*state == '/') {
        fmt_copy(taildrop_varroot, sizeof taildrop_varroot, state);
        char *slash = strrchr(taildrop_varroot, '/');
        slash[slash == taildrop_varroot ? 1 : 0] = 0;
    }
}
void taildrop_reconfig(int64_t user, const char *active_login)
{
    char path[sizeof taildrop_inbox] = "";
    if (user && *active_login && *taildrop_varroot) {
        char login[256];
        fmt_copy(login, sizeof login, active_login);
        for (char *p = login; *p; p++)
            if (*p == '@')
                *p = '-';
        if (!strchr(login, '/') && !strchr(login, '\\'))
            fmt(path, sizeof path, "%s/files/%s-uid-%lld", taildrop_varroot, login,
                (long long)user);
    }
    if (!strcmp(path, taildrop_inbox) && taildrop_inbox_fd >= 0)
        return;
    if (taildrop_inbox_fd >= 0)
        close(taildrop_inbox_fd);
    taildrop_inbox_fd = -1;
    taildrop_maybe_waiting = 0;
    taildrop_inbox_generation++;
    fmt_copy(taildrop_inbox, sizeof taildrop_inbox, path);
    if (*path && !fs_mkdir_all(path, 0700, NULL))
        taildrop_inbox_fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    taildrop_cleanup_inbox(taildrop_inbox_fd);
}

static int current_inbox(const struct taildrop_upload *u)
{
    struct stat active, current;
    return u->generation == taildrop_inbox_generation ||
        (!fstat(u->dir, &active) && !fstat(taildrop_inbox_fd, &current) &&
         active.st_dev == current.st_dev && active.st_ino == current.st_ino);
}

int taildrop_partial_active(const char *name)
{
    for (unsigned i = 0; i < TAILDROP_INCOMING_MAX; i++) {
        const struct taildrop_upload *u = &taildrop_uploads[i];
        if (u->phase != TAILDROP_UPLOAD_FREE && !strcmp(u->partial, name) && current_inbox(u))
            return 1;
    }
    return 0;
}
enum taildrop_result taildrop_begin(struct taildrop_upload **out, const char *id, const char *name,
                                    int64_t offset, int64_t length)
{
    *out = NULL;
    if (taildrop_inbox_fd < 0)
        return TAILDROP_NO_STORAGE;
    char partial[TAILDROP_NAME_SIZE];
    enum taildrop_result rc = taildrop_partial_name(partial, id, name);
    if (rc)
        return rc;
    if (taildrop_partial_active(partial))
        return TAILDROP_CONFLICT;
    /* A sender holds at most one slot, so one peer cannot keep every other one out. */
    const char *sender = partial + strlen(name);
    struct taildrop_upload *u = NULL;
    for (unsigned i = 0; i < TAILDROP_INCOMING_MAX; i++) {
        struct taildrop_upload *slot = &taildrop_uploads[i];
        if (slot->phase == TAILDROP_UPLOAD_FREE)
            u = slot;
        else if (!strcmp(slot->partial + slot->name_len, sender))
            return TAILDROP_BUSY;
    }
    if (!u)
        return TAILDROP_BUSY;
    int flags = O_RDWR | O_CLOEXEC | O_NOFOLLOW;
    int fd = openat(taildrop_inbox_fd, partial, flags | O_CREAT | O_EXCL, 0666);
    int existing = fd < 0 && errno == EEXIST;
    if (existing)
        fd = openat(taildrop_inbox_fd, partial, flags);
    if (fd < 0)
        return TAILDROP_IO;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || offset < 0 || offset > st.st_size ||
        (offset && ftruncate(fd, offset))) {
        close(fd);
        return TAILDROP_IO;
    }
    int dir = fcntl(taildrop_inbox_fd, F_DUPFD_CLOEXEC, 0);
    if (dir < 0) {
        close(fd);
        return TAILDROP_IO;
    }
    u->fd = fd;
    u->dir = dir;
    u->offset = offset;
    u->declared_size = length;
    u->started = loop_wall_clock();
    u->first_interruption = existing ? st.st_mtim : (struct timespec){.tv_nsec = UTIME_NOW};
    u->generation = taildrop_inbox_generation;
    u->name_len = (uint16_t)strlen(name);
    u->attempt = 0;
    u->done = 0;
    upload_enter(u, TAILDROP_UPLOAD_WRITING);
    fmt_copy(u->name, sizeof u->name, name);
    fmt_copy(u->partial, sizeof u->partial, partial);
    *out = u;
    taildrop_cleanup_mark_received();
    return TAILDROP_OK;
}
enum taildrop_result taildrop_write(struct taildrop_upload *u, const uint8_t *data, size_t len)
{
    if (u->phase != TAILDROP_UPLOAD_WRITING)
        return TAILDROP_IO;
    while (len) {
        ssize_t n = pwrite(u->fd, data, len, u->offset);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return TAILDROP_IO;
        data += n;
        len -= (size_t)n;
        u->offset += n;
    }
    return TAILDROP_OK;
}
void taildrop_abort(struct taildrop_upload *u)
{
    if (!u || u->phase == TAILDROP_UPLOAD_FREE)
        return;
    if (!u->done)
        taildrop_cleanup_interrupted(u->fd, current_inbox(u), u->first_interruption);
    close(u->fd);
    if (u->phase == TAILDROP_UPLOAD_COMPARING)
        close(u->existing);
    close(u->dir);
    upload_enter(u, TAILDROP_UPLOAD_FREE);
}
static enum taildrop_compare_result same_file(struct taildrop_upload *u, size_t *work)
{
    while (*work < TAILDROP_FINISH_READ_MAX) {
        size_t cap = (TAILDROP_FINISH_READ_MAX - *work) / 2;
        if (cap > sizeof u->buffer / 2)
            cap = sizeof u->buffer / 2;
        ssize_t n = pread(u->fd, u->buffer, cap, u->offset);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return TAILDROP_COMPARE_ERROR;
        size_t got = 0;
        while (got < (size_t)n) {
            ssize_t k = read(u->existing, u->buffer + sizeof u->buffer / 2 + got, (size_t)n - got);
            if (k < 0 && errno == EINTR)
                continue;
            if (k <= 0)
                return k < 0 ? TAILDROP_COMPARE_ERROR : TAILDROP_COMPARE_DIFFERENT;
            got += (size_t)k;
        }
        *work += 2 * (size_t)n;
        if (memcmp(u->buffer, u->buffer + sizeof u->buffer / 2, (size_t)n) != 0)
            return TAILDROP_COMPARE_DIFFERENT;
        if (!n)
            return TAILDROP_COMPARE_SAME;
        u->offset += n;
    }
    return TAILDROP_COMPARE_PENDING;
}
static int same_destination(struct taildrop_upload *u)
{
    struct stat open_file, named_file;
    return !fstat(u->existing, &open_file) &&
        !fstatat(u->dir, u->name, &named_file, AT_SYMLINK_NOFOLLOW) &&
        open_file.st_dev == named_file.st_dev && open_file.st_ino == named_file.st_ino;
}
static enum taildrop_result finalize(struct taildrop_upload *u)
{
    size_t work = 0;
    struct stat st, dst;
    if (fstat(u->fd, &st))
        return TAILDROP_IO;
    for (; u->attempt < (uint8_t)TAILDROP_NAME_ATTEMPTS; u->attempt++) {
        if (u->phase == TAILDROP_UPLOAD_FINALIZING) {
            if (fstatat(u->dir, u->name, &dst, AT_SYMLINK_NOFOLLOW)) {
                if (errno != ENOENT)
                    return TAILDROP_IO;
                return renameat(u->dir, u->partial, u->dir, u->name) ? TAILDROP_IO : TAILDROP_OK;
            }
            if (S_ISREG(dst.st_mode) && st.st_size == dst.st_size) {
                u->existing = openat(u->dir, u->name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
                if (u->existing < 0)
                    return TAILDROP_IO;
                u->offset = 0;
                upload_enter(u, TAILDROP_UPLOAD_COMPARING);
            }
        }
        if (u->phase == TAILDROP_UPLOAD_COMPARING) {
            enum taildrop_compare_result same = same_file(u, &work);
            if (same == TAILDROP_COMPARE_PENDING)
                return TAILDROP_PENDING;
            int changed = same == TAILDROP_COMPARE_SAME && !same_destination(u);
            close(u->existing);
            upload_enter(u, TAILDROP_UPLOAD_FINALIZING);
            if (changed)
                return TAILDROP_PENDING;
            if (same == TAILDROP_COMPARE_ERROR)
                return TAILDROP_IO;
            if (same == TAILDROP_COMPARE_SAME)
                return unlinkat(u->dir, u->partial, 0) ? TAILDROP_IO : TAILDROP_OK;
        }
        char next[TAILDROP_NAME_SIZE];
        if (taildrop_next_name(next, sizeof next, u->name))
            return TAILDROP_IO;
        fmt_copy(u->name, sizeof u->name, next);
    }
    return TAILDROP_IO;
}
enum taildrop_result taildrop_finish(struct taildrop_upload *u)
{
    if (u->phase == TAILDROP_UPLOAD_WRITING) {
        if (ftruncate(u->fd, u->offset)) {
            taildrop_abort(u);
            return TAILDROP_IO;
        }
        int writer = u->fd, reader = openat(u->dir, u->partial, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (reader >= 0)
            u->fd = reader;
        if (reader < 0 || close(writer)) {
            taildrop_abort(u);
            return TAILDROP_IO;
        }
        upload_enter(u, TAILDROP_UPLOAD_FINALIZING);
    }
    enum taildrop_result rc = finalize(u);
    u->done = rc == TAILDROP_OK;
    if (rc == TAILDROP_OK && u->generation == taildrop_inbox_generation) {
        taildrop_maybe_waiting = 1;
        if (taildrop_notify)
            taildrop_notify();
    }
    if (rc != TAILDROP_PENDING)
        taildrop_abort(u);
    return rc;
}
/* Format a failed operation on name with errno `error`, the inbox path redacted. */
static void failure_text(char out[TAILDROP_ERROR_SIZE], const char *operation, const char *name,
                         int error)
{
    if (taildrop_name(name) || taildrop_inbox_fd < 0) {
        fmt_copy(out, TAILDROP_ERROR_SIZE,
                 taildrop_inbox_fd < 0 ? TAILDROP_NO_STORAGE_TEXT : "invalid filename");
        return;
    }
    uint32_t a = 1, b = 0;
    const char *parts[] = {taildrop_inbox, "/", name};
    for (unsigned i = 0; i < sizeof parts / sizeof parts[0]; i++)
        for (const unsigned char *p = (const unsigned char *)parts[i]; *p; p++) {
            a = (a + *p) % 65521;
            b = (b + a) % 65521;
        }
    fmt(out, TAILDROP_ERROR_SIZE, "%s redacted.%x: %s", operation, (b << 16) | a,
        go_errno_text(error));
}
enum taildrop_result taildrop_open(const char *name, int *fd, int64_t *size,
                                   char error[TAILDROP_ERROR_SIZE])
{
    int e = EINVAL;
    struct stat st;
    *fd = -1;
    if (!taildrop_name(name)) {
        int file = openat(taildrop_inbox_fd, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (file < 0)
            e = errno;
        else if (fstat(file, &st) || !S_ISREG(st.st_mode))
            close(file);
        else {
            *fd = file;
            *size = st.st_size;
            return TAILDROP_OK;
        }
    }
    failure_text(error, "open", name, e);
    return TAILDROP_IO;
}
enum taildrop_result taildrop_partial(const char *id, const char *name, int *fd)
{
    char partial[TAILDROP_NAME_SIZE];
    *fd = -1;
    if (taildrop_partial_name(partial, id, name))
        return TAILDROP_IO;
    *fd = openat(taildrop_inbox_fd, partial, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (*fd >= 0)
        return TAILDROP_OK;
    return errno == ENOENT ? TAILDROP_NOT_FOUND : TAILDROP_IO;
}
enum taildrop_result taildrop_delete(const char *name, char error[TAILDROP_ERROR_SIZE])
{
    if (!taildrop_name(name) && (!unlinkat(taildrop_inbox_fd, name, 0) || errno == ENOENT))
        return TAILDROP_OK;
    /* An invalid name's text says so whatever the errno. */
    failure_text(error, "remove", name, errno);
    return TAILDROP_IO;
}
int taildrop_has_files_waiting(void)
{
    if (!taildrop_maybe_waiting)
        return 0;
    char cursor[TAILDROP_NAME_SIZE] = "";
    int64_t size;
    taildrop_maybe_waiting = taildrop_list(cursor, &size) == TAILDROP_LIST_ENTRY;
    return taildrop_maybe_waiting;
}

static void incoming_file(struct json_w *w, const struct taildrop_upload *u)
{
    char time[40];
    fmt_time(time, sizeof time, u->started.tv_sec, (uint32_t)u->started.tv_nsec, 0);
    json_obj(w);
    json_key(w, "Name");
    json_str(w, u->partial, u->name_len);
    json_key_str(w, "Started", time);
    json_key_i64(w, "DeclaredSize", u->declared_size);
    /* v1.104.7's PutFile copies to the underlying writer, bypassing incomingFile.Write. */
    json_key_i64(w, "Received", 0);
    if (u->done) {
        char path[sizeof taildrop_inbox + TAILDROP_NAME_SIZE];
        fmt(path, sizeof path, "%s/%s", taildrop_inbox, u->name);
        json_key_str(w, "FinalPath", path);
        json_key_bool(w, "Done", 1);
    }
    json_obj_end(w);
}

void taildrop_write_incoming(struct json_w *w)
{
    const struct taildrop_upload *a = &taildrop_uploads[0], *b = &taildrop_uploads[1];
    if (b->started.tv_sec < a->started.tv_sec ||
        (b->started.tv_sec == a->started.tv_sec && b->started.tv_nsec < a->started.tv_nsec)) {
        const struct taildrop_upload *swap = a;
        a = b;
        b = swap;
    }
    _Static_assert(TAILDROP_INCOMING_MAX == 2, "update incoming file ordering for more slots");
    const struct taildrop_upload *sorted[] = {a, b};
    json_arr(w);
    for (unsigned i = 0; i < TAILDROP_INCOMING_MAX; i++)
        if (sorted[i]->phase != TAILDROP_UPLOAD_FREE &&
            sorted[i]->generation == taildrop_inbox_generation)
            incoming_file(w, sorted[i]);
    json_arr_end(w);
}
