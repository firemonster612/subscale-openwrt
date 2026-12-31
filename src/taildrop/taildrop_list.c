/* List the inbox: waiting files one cursor step at a time, one sender's partials in one pass.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "taildrop/taildrop.h"
#include "taildrop/taildrop_internal.h"
#include <dirent.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static DIR *open_inbox(void)
{
    int fd = openat(taildrop_inbox_dir(), ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    DIR *dir = fd >= 0 ? fdopendir(fd) : NULL;
    if (!dir && fd >= 0)
        close(fd);
    return dir;
}
/* Whether dir's entry name is a regular file, and its size. */
static int regular(DIR *dir, const char *name, int64_t *size)
{
    struct stat st;
    int fd = dirfd(dir);
    if (fd < 0 || fstatat(fd, name, &st, AT_SYMLINK_NOFOLLOW) || !S_ISREG(st.st_mode))
        return 0;
    *size = st.st_size;
    return 1;
}

enum taildrop_listed taildrop_list(char cursor[TAILDROP_NAME_SIZE], int64_t *size)
{
    if (taildrop_inbox_dir() < 0)
        return TAILDROP_LIST_END;
    DIR *dir = open_inbox();
    if (!dir)
        return TAILDROP_LIST_ERROR;
    char next[TAILDROP_NAME_SIZE] = "";
    struct dirent *entry;
    int64_t found;
    while ((entry = readdir(dir))) {
        const char *name = entry->d_name;
        if (strcmp(name, cursor) <= 0 || (*next && strcmp(name, next) >= 0))
            continue; /* not after the cursor, or not before the best entry so far */
        if (taildrop_name(name) || !regular(dir, name, &found))
            continue;
        fmt_copy(next, sizeof next, name);
        *size = found;
    }
    closedir(dir);
    if (!*next)
        return TAILDROP_LIST_END;
    fmt_copy(cursor, TAILDROP_NAME_SIZE, next);
    return TAILDROP_LIST_ENTRY;
}

void taildrop_partials_open(struct taildrop_partials *l, const char *id)
{
    l->dir = NULL;
    l->used = l->count = l->next = 0;
    if (taildrop_inbox_dir() >= 0 && !taildrop_partial_suffix(l->suffix, sizeof l->suffix, id))
        l->dir = open_inbox();
}
void taildrop_partials_close(struct taildrop_partials *l)
{
    if (l->dir)
        closedir(l->dir);
    l->dir = NULL;
}
static int has_suffix(const char *name, const char *suffix)
{
    size_t n = strlen(name), sn = strlen(suffix);
    return n >= sn && !strcmp(name + n - sn, suffix);
}
/* Full when one more name of the longest length might not fit. */
static int batch_full(const struct taildrop_partials *l)
{
    return l->count == TAILDROP_PARTIALS_MAX || sizeof l->names - l->used < TAILDROP_NAME_SIZE;
}
static void batch_add(struct taildrop_partials *l, const char *name)
{
    uint16_t at = l->used;
    size_t len = strlen(name) + 1;
    memcpy(l->names + at, name, len);
    l->used = (uint16_t)(l->used + len);
    unsigned i = l->count++;
    for (; i && strcmp(l->names + l->sorted[i - 1], name) > 0; i--)
        l->sorted[i] = l->sorted[i - 1];
    l->sorted[i] = at;
}
enum taildrop_listed taildrop_partials_next(struct taildrop_partials *l, const char **name)
{
    if (l->count && l->next == l->count)
        l->used = l->count = l->next = 0; /* the batch is all handed out */
    int64_t size;
    for (unsigned read = 0; l->dir && !batch_full(l); read++) {
        if (read == TAILDROP_PARTIALS_SCAN)
            return TAILDROP_LIST_PENDING;
        const struct dirent *entry = readdir(l->dir);
        if (!entry)
            taildrop_partials_close(l);
        else if (has_suffix(entry->d_name, l->suffix) && regular(l->dir, entry->d_name, &size))
            batch_add(l, entry->d_name);
    }
    if (l->next == l->count)
        return TAILDROP_LIST_END;
    *name = l->names + l->sorted[l->next++];
    return TAILDROP_LIST_ENTRY;
}
