/* Run WebDAV filesystem operations with bounded directory walks.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "base/fs.h"
#include "drive/drive_internal.h"
#include "drive/drive_lock.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

struct drive_entry {
    int dir, root;
    const char *name;
    size_t prefix;
};

struct drive_copy {
    struct drive_walk *walk;
    char *scratch;
    int overwrite, shallow;
};

/* Save d_off before descending so every level can share the same directory buffer. */
static int next_child(int fd, char *scratch, char name[DRIVE_NAME_CAP], int64_t *offset)
{
    for (;;) {
        ssize_t n = syscall(SYS_getdents64, fd, scratch, DRIVE_DIRENTS_CAP);
        if (n <= 0)
            return (int)n;
        for (size_t i = 0; i < (size_t)n;) {
            const struct dirent *e = (const struct dirent *)(scratch + i);
            i += e->d_reclen;
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
                continue;
            if (fmt_copy(name, DRIVE_NAME_CAP, e->d_name) >= DRIVE_NAME_CAP) {
                errno = ENAMETOOLONG;
                return -1;
            }
            if (offset) {
                *offset = e->d_off;
                return 1;
            }
            return lseek(fd, (off_t)e->d_off, FS_SEEK_SET) < 0 ? -1 : 1;
        }
    }
}

static int remove_or_open(struct drive_entry entry, unsigned depth, int *fd)
{
    *fd = -1;
    if (!unlinkat(entry.dir, entry.name, 0) || errno == ENOENT)
        return 0;
    int error = errno;
    if (error != EISDIR && error != EPERM && error != EACCES)
        return error;
    if (!unlinkat(entry.dir, entry.name, AT_REMOVEDIR) || errno == ENOENT)
        return 0;
    if (errno == ENOTDIR)
        return error;
    if (depth == DRIVE_DELETE_DEPTH)
        return ELOOP;
    *fd = openat(entry.dir, entry.name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (*fd >= 0 || errno == ENOENT)
        return 0;
    return errno == ENOTDIR || errno == ELOOP ? error : errno;
}

static void record_removal(struct drive_remove_level *level, int error)
{
    if (!error)
        level->removed = 1;
    else if (!level->error)
        level->error = error;
}

static int remove_tree(struct drive_entry root, char *scratch, struct drive_walk *walk)
{
    struct drive_remove_level *levels = walk->remove;
    unsigned depth = 0;
    for (;;) {
        struct drive_remove_level *level = &levels[depth];
        char name[DRIVE_NAME_CAP];
        int next = next_child(level->fd, scratch, name, NULL);
        if (next > 0) {
            int child;
            int error = remove_or_open((struct drive_entry){.dir = level->fd, .name = name},
                                       depth + 1, &child);
            if (child < 0) {
                record_removal(level, error);
                continue;
            }
            size_t at = depth ? level->name_at + strlen(walk->names + level->name_at) + 1 : 0;
            size_t len = strlen(name) + 1;
            if (len > sizeof walk->names - at) {
                close(child);
                record_removal(level, ENAMETOOLONG);
                continue;
            }
            memcpy(walk->names + at, name, len);
            levels[++depth] = (struct drive_remove_level){.fd = child, .name_at = (uint16_t)at};
            continue;
        }
        struct drive_entry dir = root;
        if (depth)
            dir = (struct drive_entry){.dir = levels[depth - 1].fd,
                                       .name = walk->names + level->name_at};
        int error = next < 0 ? errno : 0;
        if (!error && unlinkat(dir.dir, dir.name, AT_REMOVEDIR) && errno != ENOENT) {
            int unlink_error = errno;
            /* Removing entries can reshuffle the directory, as in Go's os.RemoveAll. */
            if (unlink_error == ENOTEMPTY && level->removed) {
                level->removed = 0;
                if (lseek(level->fd, 0, FS_SEEK_SET) >= 0)
                    continue;
            }
            error = level->error ? level->error : unlink_error;
        }
        close(level->fd);
        if (!depth)
            return error;
        record_removal(&levels[--depth], error);
    }
}

static int remove_entry(struct drive_entry entry, char *scratch, struct drive_walk *walk)
{
    int fd;
    int error = remove_or_open(entry, 0, &fd);
    if (fd < 0)
        return error;
    walk->remove[0] = (struct drive_remove_level){.fd = fd};
    return remove_tree(entry, scratch, walk);
}

unsigned drive_delete(struct drive_request *r)
{
    unsigned status = drive_lock_request(r, r->relative, NULL);
    if (status)
        return status;
    struct stat st;
    drive_resolve_disk(r->root, r->relative, r->disk);
    if (stat(r->disk, &st))
        return errno == ENOENT ? 404 : 405;
    if (!strcmp(r->relative, "/") ||
        remove_entry((struct drive_entry){.dir = AT_FDCWD, .name = r->disk}, r->scratch,
                     &r->work->walk))
        return 405;
    return 204;
}

unsigned drive_mkcol(struct drive_request *r)
{
    unsigned status = drive_lock_request(r, r->relative, NULL);
    if (status)
        return status;
    if (r->fixed_body)
        return 415;
    drive_resolve_disk(r->root, r->relative, r->disk);
    if (fs_mkdir(r->disk, 0777))
        return errno == ENOENT ? 409 : 405;
    return 201;
}

static unsigned copy_file(int src, struct drive_entry dst, mode_t mode, char *scratch)
{
    int fd = openat(dst.dir, dst.name, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC | O_NONBLOCK, mode);
    if (fd < 0)
        return errno == ENOENT ? 409 : 403;
    ssize_t n;
    do {
        n = read(src, scratch, DRIVE_IO_CAP);
        if (n < 0 && errno == EINTR)
            n = 1;
        else if (n > 0 && write_all(fd, scratch, (size_t)n))
            n = -1;
    } while (n > 0);
    return close(fd) || n < 0 ? 500 : 0;
}

static unsigned prepare_destination(struct drive_entry dst, int overwrite, char *scratch,
                                    struct drive_walk *walk)
{
    struct stat st;
    if (fstatat(dst.dir, dst.name, &st, 0))
        return errno == ENOENT ? 201 : 403;
    if (!overwrite)
        return 412;
    if (!dst.root && !remove_entry(dst, scratch, walk))
        return 204;
    return 403;
}

static struct drive_entry resolve_entry(const struct drive_copy *copy, struct drive_entry entry)
{
    char *out = copy->scratch + DRIVE_IO_CAP;
    memcpy(out, entry.name, strlen(entry.name) + 1);
    drive_resolve_path(entry.dir, out, entry.prefix, DRIVE_DISK_CAP);
    entry.name = out;
    return entry;
}

static unsigned copy_open_file(const struct drive_copy *copy, int fd, struct drive_entry dst,
                               int *child_dst)
{
    struct stat st;
    if (fstat(fd, &st))
        return errno == ENOENT ? 404 : 500;
    struct drive_entry target = resolve_entry(copy, dst);
    unsigned status = prepare_destination(target, copy->overwrite, copy->scratch, copy->walk);
    if (status >= 400)
        return status;
    if (status == 204)
        target = resolve_entry(copy, dst);
    unsigned error = 0;
    mode_t mode = st.st_mode & 0777;
    if (!S_ISDIR(st.st_mode))
        error = copy_file(fd, target, mode, copy->scratch);
    else if (mkdirat(target.dir, target.name, mode))
        error = 403;
    else if (!copy->shallow) {
        *child_dst = openat(target.dir, target.name, O_PATH | O_DIRECTORY | O_CLOEXEC);
        if (*child_dst < 0)
            error = 403;
    }
    return error ? error : status;
}

static unsigned copy_entry(const struct drive_copy *copy, struct drive_entry src,
                           struct drive_entry dst, struct drive_copy_level *children)
{
    *children = (struct drive_copy_level){.src = -1, .dst = -1};
    src = resolve_entry(copy, src);
    int fd = openat(src.dir, src.name, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0)
        return errno == ENOENT ? 404 : 500;
    unsigned status = copy_open_file(copy, fd, dst, &children->dst);
    if (children->dst < 0)
        close(fd);
    else
        children->src = fd;
    return status;
}

static void close_copy_level(struct drive_copy_level level)
{
    close(level.src);
    close(level.dst);
}

static unsigned copy_tree(const struct drive_copy *copy, struct drive_entry src,
                          struct drive_entry dst)
{
    struct drive_copy_level root;
    unsigned status = copy_entry(copy, src, dst, &root);
    if (root.dst < 0)
        return status;
    struct drive_copy_level *levels = copy->walk->copy;
    levels[0] = root;
    unsigned depth = 1, error = 0;
    while (depth && !error) {
        const struct drive_copy_level level = levels[depth - 1];
        char name[DRIVE_NAME_CAP];
        int next = next_child(level.src, copy->scratch, name, NULL);
        if (next < 0)
            error = 403;
        else if (!next)
            close_copy_level(levels[--depth]);
        else if (depth == DRIVE_COPY_DEPTH)
            error = 500;
        else {
            struct drive_copy_level children;
            unsigned child =
                copy_entry(copy, (struct drive_entry){.dir = level.src, .name = name},
                           (struct drive_entry){.dir = level.dst, .name = name}, &children);
            if (child >= 400)
                error = child;
            else if (children.dst >= 0)
                levels[depth++] = children;
        }
    }
    while (depth)
        close_copy_level(levels[--depth]);
    return error ? error : status;
}

static unsigned move(struct drive_request *r)
{
    int overwrite = !strcmp(drive_header(r, DRIVE_OVERWRITE), "T");
    drive_resolve_disk(r->root, r->destination, r->dest_disk);
    struct drive_entry dst = {
        .dir = AT_FDCWD, .name = r->dest_disk, .root = !strcmp(r->destination, "/")};
    unsigned status = prepare_destination(dst, overwrite, r->scratch, &r->work->walk);
    if (status >= 400)
        return status;
    drive_resolve_disk(r->root, r->relative, r->disk);
    if (status == 204)
        drive_resolve_disk(r->root, r->destination, r->dest_disk);
    if (dst.root || !strcmp(r->relative, "/") ||
        fs_rename_at(AT_FDCWD, r->disk, AT_FDCWD, r->dest_disk))
        return 403;
    return status;
}

unsigned drive_copy_move(struct drive_request *r)
{
    unsigned status = drive_destination(r);
    if (status)
        return status;
    int copy = !strcmp(drive_header(r, DRIVE_METHOD), "COPY");
    status = drive_lock_request(r, copy ? NULL : r->relative, r->destination);
    if (status)
        return status;
    const char *depth = drive_header(r, DRIVE_DEPTH);
    int shallow = copy && !strcmp(depth, "0");
    if (*depth && !shallow && strcmp(depth, "infinity") != 0)
        return 400;
    if (!copy)
        return move(r);
    int overwrite = strcmp(drive_header(r, DRIVE_OVERWRITE), "F") != 0;
    const struct drive_copy job = {&r->work->walk, r->scratch, overwrite, shallow};
    size_t prefix = drive_root_length(r->root);
    struct drive_entry src = {.dir = AT_FDCWD, .name = r->disk, .prefix = prefix};
    struct drive_entry dst = {.dir = AT_FDCWD,
                              .name = r->dest_disk,
                              .prefix = prefix,
                              .root = !strcmp(r->destination, "/")};
    return copy_tree(&job, src, dst);
}

/* Resources that disappeared or cannot be opened during the walk are skipped. */
static int find_path_error(int error)
{
    return error == EACCES || error == EPERM || error == ENOENT || error == ENOTDIR ||
        error == ELOOP || error == ENAMETOOLONG;
}

static int visit_resource(const char *disk, const char *href, size_t href_limit, drive_visit *visit,
                          void *ctx)
{
    int fd = open(disk, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
    if (fd < 0)
        return find_path_error(errno) ? 0 : -1;
    struct stat st;
    int result;
    if (fstat(fd, &st))
        result = find_path_error(errno) ? 0 : -1;
    else if (S_ISDIR(st.st_mode) && strlen(href) == href_limit)
        /* A collection href adds a trailing slash. */
        result = 0;
    else
        result = visit(ctx, href, *href ? strrchr(disk, '/') + 1 : "", fd, &st)
            ? -1
            : S_ISDIR(st.st_mode);
    close(fd);
    return result;
}

static int find_child(const char *path, char *dirents, char name[DRIVE_NAME_CAP], int64_t *offset)
{
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0)
        return find_path_error(errno) ? 0 : -1;
    int result = -1;
    if (!*offset || lseek(fd, (off_t)*offset, FS_SEEK_SET) >= 0)
        result = next_child(fd, dirents, name, offset);
    close(fd);
    return result;
}

int drive_walk_find(struct drive_request *r, int depth, drive_visit *visit, void *ctx)
{
    char *disk = r->disk;
    char *dirents = r->scratch + DRIVE_IO_CAP;
    char *href = dirents + DRIVE_DIRENTS_CAP;
    size_t prefix = drive_root_length(r->root);
    const char *relative = !strcmp(r->relative, "/") ? "" : r->relative;
    size_t href_len = strlen(relative);
    size_t href_limit = DRIVE_PATH_MAX - (strlen(r->path) - href_len);
    memcpy(href, relative, href_len + 1);
    drive_resolve_disk(r->root, r->relative, disk);
    int root = visit_resource(disk, href, href_limit, visit, ctx);
    if (root <= 0 || !depth)
        return root < 0 ? -1 : 0;

    int64_t *offsets = r->work->find.offsets;
    unsigned level = 0;
    offsets[0] = 0;
    size_t at = strlen(disk);
    for (;;) {
        char name[DRIVE_NAME_CAP];
        int next = find_child(disk, dirents, name, &offsets[level]);
        if (next < 0)
            return -1;
        if (!next) {
            if (!level)
                return 0;
            level--;
            *strrchr(disk + prefix, '/') = 0;
            at = strlen(disk);
            *strrchr(href, '/') = 0;
            href_len = strlen(href);
            continue;
        }
        size_t len = strlen(name) + 1;
        if (at + len >= DRIVE_DISK_CAP || href_len + len > href_limit)
            continue;
        disk[at] = href[href_len] = '/';
        memcpy(disk + at + 1, name, len);
        memcpy(href + href_len + 1, name, len);
        drive_resolve_path(AT_FDCWD, disk, at, DRIVE_DISK_CAP);
        int directory = visit_resource(disk, href, href_limit, visit, ctx);
        if (directory < 0)
            return -1;
        if (directory && depth < 0) {
            offsets[++level] = 0;
            at = strlen(disk);
            href_len += len;
        } else {
            disk[at] = href[href_len] = 0;
        }
    }
}
