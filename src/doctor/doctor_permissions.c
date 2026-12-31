/* Report process identity, groups and Linux capability sets.
 * After doctor/ and feature/doctor, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/log.h"
#include "doctor/doctor_internal.h"
#include <errno.h>
#include <grp.h>
#include <linux/limits.h>
#include <pwd.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

/* formatUserID and formatGroupID: the ID, then the name Go's %q quotes or <unknown>. */
static size_t id_text(char *out, size_t cap, unsigned id, int group)
{
    char buf[1024], quoted[300];
    const char *name = NULL;
    struct passwd pw, *pwp = NULL;
    struct group gr, *grp = NULL;
    if (!group && !getpwuid_r(id, &pw, buf, sizeof buf, &pwp) && pwp)
        name = pw.pw_name;
    if (group && !getgrgid_r(id, &gr, buf, sizeof buf, &grp) && grp)
        name = gr.gr_name;
    if (!name)
        return fmt(out, cap, "%u(<unknown>)", id);
    flag_quote(quoted, sizeof quoted, name);
    return fmt(out, cap, "%u(%s)", id, quoted);
}

enum {
    DOCTOR_GROUPS_MAX = 512
};

size_t doctor_format_groups(char *out, size_t cap, const gid_t *groups, size_t count)
{
    size_t n = 0;
    if (cap)
        out[0] = 0;
    for (size_t i = 0; i < count && i < DOCTOR_GROUPS_MAX && n + 1 < cap; i++) {
        if (i)
            out[n++] = ',';
        n += id_text(out + n, cap - n, groups[i], 1);
    }
    return n;
}

static size_t supplementary_groups(gid_t groups[DOCTOR_GROUPS_MAX])
{
    int count = getgroups(0, NULL);
    if (count <= 0 || count > NGROUPS_MAX)
        return 0;
    if (count <= DOCTOR_GROUPS_MAX) {
        int n = getgroups(DOCTOR_GROUPS_MAX, groups);
        return n > 0 ? (size_t)n : 0;
    }
    /* Linux requires space for the entire list even when only its prefix is used. */
    size_t bytes = (size_t)count * sizeof *groups;
    gid_t *all = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (all == MAP_FAILED)
        return 0;
    int n = getgroups(count, all);
    if (n > DOCTOR_GROUPS_MAX)
        n = DOCTOR_GROUPS_MAX;
    if (n > 0)
        memcpy(groups, all, (size_t)n * sizeof *groups);
    munmap(all, bytes);
    return n > 0 ? (size_t)n : 0;
}

/* permissions.Check: real, effective and saved IDs, the groups and the capability sets. */
void doctor_permissions(const struct doctor_log *l)
{
    uid_t uid[3];
    gid_t gid[3], groups[DOCTOR_GROUPS_MAX];
    (void)getresuid(&uid[0], &uid[1], &uid[2]);
    (void)getresgid(&gid[0], &gid[1], &gid[2]);
    size_t count = supplementary_groups(groups);
    static const char *const names[] = {"ruid", "euid", "suid", "rgid", "egid", "sgid"};
    const unsigned uids = sizeof uid / sizeof uid[0];
    char text[LOG_LINE_MAX];
    size_t n = 0;
    for (unsigned i = 0; i < sizeof names / sizeof names[0] && n < sizeof text; i++) {
        n += fmt(text + n, sizeof text - n, "%s%s=", i ? " " : "", names[i]);
        if (n < sizeof text)
            n += id_text(text + n, sizeof text - n, i < uids ? uid[i] : gid[i - uids], i >= uids);
    }
    if (n < sizeof text)
        n += fmt(text + n, sizeof text - n, " groups=");
    if (n < sizeof text)
        n += doctor_format_groups(text + n, sizeof text - n, groups, count);
    struct {
        uint32_t version;
        int pid;
    } head = {0x20080522, 0}; /* _LINUX_CAPABILITY_VERSION_3, this process */
    struct {
        uint32_t effective, permitted, inheritable;
    } data[2];
    if (n >= sizeof text)
        n = sizeof text - 1;
    if (syscall(SYS_capget, &head, data))
        fmt(text + n, sizeof text - n, " caperr=%s", go_errno_text(errno));
    else
        fmt(text + n, sizeof text - n,
            " cap_effective=%08x cap_permitted=%08x cap_inheritable=%08x", data[0].effective,
            data[0].permitted, data[0].inheritable);
    doctor_printf(l, "%s", text);
}
