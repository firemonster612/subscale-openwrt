/* Resolve canonically equivalent on-disk names after Taildrive's exact lookup misses.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/utf8_nfc.h"
#include "drive/drive_internal.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

enum {
    /* x/text NFC has at most 3x expansion before stream-safe joiners. */
    NFC_NAME_CAP = 4 * DRIVE_NAME_CAP,
};

static int is_ascii(const char *s, size_t len)
{
    for (size_t i = 0; i < len; i++)
        if ((unsigned char)s[i] >= 0x80)
            return 0;
    return 1;
}

static int equivalent(int fd, const uint8_t *want, size_t len, char match[DRIVE_NAME_CAP])
{
    _Alignas(struct dirent) char entries[DRIVE_DIRENTS_CAP];
    for (;;) {
        ssize_t n = syscall(SYS_getdents64, fd, entries, sizeof entries);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return !n && *match;
        for (size_t i = 0; i < (size_t)n;) {
            const struct dirent *e = (const struct dirent *)(entries + i);
            i += e->d_reclen;
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
                continue;
            struct stat st;
            if (fstatat(fd, e->d_name, &st, AT_SYMLINK_NOFOLLOW)) {
                if (errno == ENOENT)
                    continue;
                return 0;
            }
            if (!*match) {
                uint8_t got[NFC_NAME_CAP];
                size_t size = strlen(e->d_name);
                if (size < DRIVE_NAME_CAP &&
                    utf8_nfc(got, sizeof got, (const uint8_t *)e->d_name, size) == len &&
                    !memcmp(got, want, len))
                    memcpy(match, e->d_name, size + 1);
            }
        }
    }
}

/* Appends the on-disk spelling of the component part to the resolved prefix path[0, at).
 * Returns the new prefix length, or 0 if no entry matches or the result does not fit in cap. */
static size_t resolve_part(int dir, char *path, size_t at, const char *part, size_t len, size_t cap)
{
    struct stat st;
    if (at + len < cap) {
        memcpy(path + at, part, len);
        path[at + len] = 0;
        if (is_ascii(part, len) || !fstatat(dir, path, &st, 0))
            return at + len;
    }
    uint8_t want[NFC_NAME_CAP];
    size_t n = utf8_nfc(want, sizeof want, (const uint8_t *)part, len);
    if (n == SIZE_MAX)
        return 0;
    path[at] = 0;
    int fd = openat(dir, *path ? path : ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    char match[DRIVE_NAME_CAP] = "";
    int found = equivalent(fd, want, n, match);
    close(fd);
    size_t size = strlen(match);
    if (!found || at + size >= cap)
        return 0;
    memcpy(path + at, match, size + 1);
    return at + size;
}

/* Rebuilds path from prefix by resolving each component of rest, keeping the rest as given
 * after the first component with no match. Returns 0 if the result does not fit in cap. */
static int resolve_rest(int dir, char *path, size_t prefix, const char *rest, size_t cap)
{
    size_t at = prefix;
    if (*rest == '/')
        path[at++] = *rest++;
    while (*rest) {
        size_t len = strcspn(rest, "/");
        size_t next = resolve_part(dir, path, at, rest, len, cap);
        if (!next) {
            size_t tail = strlen(rest);
            if (at + tail >= cap)
                return 0;
            memcpy(path + at, rest, tail + 1);
            return 1;
        }
        at = next;
        rest += len;
        if (*rest) {
            if (at + 1 >= cap)
                return 0;
            path[at++] = *rest++;
            path[at] = 0;
        }
    }
    return 1;
}

void drive_resolve_path(int dir, char *path, size_t prefix, size_t cap)
{
    struct stat st;
    const char *relative = path + prefix;
    size_t len = strlen(relative);
    if (is_ascii(relative, len) || !fstatat(dir, path, &st, 0) || errno != ENOENT ||
        len >= DRIVE_DISK_CAP)
        return;
    /* Only the resolved path's length counts, as in Go, so the unresolved rest is kept apart. */
    char rest[DRIVE_DISK_CAP];
    memcpy(rest, relative, len + 1);
    if (!resolve_rest(dir, path, prefix, rest, cap))
        memcpy(path + prefix, rest, len + 1);
}
