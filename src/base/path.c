/* Clean filesystem paths lexically without resolving symlinks.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/path.h"
#include "base/lit.h"
#include <stddef.h>
#include <string.h>

void path_clean(char *path)
{
    size_t read_at = 0, written = 0, root = path[0] == '/';
    if (root)
        path[written++] = '/';
    while (path[read_at]) {
        if (path[read_at] == '/') {
            read_at++;
            continue;
        }
        size_t start = read_at, n = strcspn(path + read_at, "/");
        read_at += n;
        if (n == 1 && path[start] == '.')
            continue;
        if (IS_LIT(path + start, n, "..")) {
            size_t last = written;
            while (last > root && path[last - 1] != '/')
                last--;
            if (written > root && !IS_LIT(path + last, written - last, "..")) {
                written = last > root ? last - 1 : root;
                continue;
            }
            if (root)
                continue;
        }
        if (written > root)
            path[written++] = '/';
        memmove(path + written, path + start, n);
        written += n;
    }
    if (!written)
        path[written++] = '.';
    path[written] = 0;
}
