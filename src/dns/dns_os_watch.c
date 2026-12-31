/* Direct mode's resolv.conf watch: notice another program overwriting the file and
 * set our configuration again, at most ten times in a burst. Ported from Tailscale
 * net/dns, Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/hex.h"
#include "base/log.h"
#include "base/loop.h"
#include "crypto/crypto.h"
#include "dns/dns_os_internal.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/types.h>
#include <unistd.h>

static struct {
    struct loop_fd fd;
    int inode;
    uint64_t last_attempt;
    uint8_t warned, warned_digest[16]; /* the foreign contents last logged */
    unsigned tramples;
} watch;

enum {
    TRAMPLE_RESET_MS = 5000,
    TRAMPLE_LIMIT = 10,
    FILE_CHANGES = IN_ATTRIB | IN_CLOSE_WRITE | IN_MODIFY,
    ENTRY_CHANGES = FILE_CHANGES | IN_CREATE | IN_DELETE | IN_MOVE,
    INODE_CHANGES = FILE_CHANGES | IN_DELETE_SELF | IN_MOVE_SELF
};
static void watch_event(struct loop_fd *f, uint32_t events);
void dns_os_watch_start(void)
{
    if (!watch.fd.cb) {
        watch.fd.fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
        if (watch.fd.fd < 0)
            return;
        if (inotify_add_watch(watch.fd.fd, "/etc", ENTRY_CHANGES) < 0) {
            close(watch.fd.fd);
            return;
        }
        watch.fd.cb = watch_event;
        watch.fd.events = EPOLLIN;
        if (loop_add(&watch.fd)) {
            close(watch.fd.fd);
            watch.fd.cb = NULL;
            return;
        }
    }
    /* A bind-mounted file can change without an event on /etc. Watch its
     * inode too, and re-arm after replacing the directory entry. */
    watch.inode = inotify_add_watch(watch.fd.fd, DNS_OS_RESOLV_CONF, INODE_CHANGES);
}

/* Go's %q uses C escapes, not JSON escapes. Stream its diagnostic so the
 * reference's 1024-byte limit does not need another large buffer. */
static void log_trampled(const char *conf, int len)
{
    static const char prefix[] = "trample: resolv.conf changed from what we expected. did some "
                                 "other program interfere? current contents: \"";
    (void)write_all(2, prefix, sizeof prefix - 1);
    for (int i = 0; i < len && i < 1024; i++) {
        unsigned char c = (unsigned char)conf[i];
        char escaped[4] = {'\\', 'x', hex_lower[c >> 4], hex_lower[c & 15]};
        size_t count = 4;
        if (c == '"' || c == '\\') {
            escaped[1] = (char)c;
            count = 2;
        } else if (c >= 7 && c <= 13) {
            escaped[1] = "abtnvfr"[c - 7];
            count = 2;
        } else if (c >= 32 && c != 127) {
            escaped[0] = (char)c;
            count = 1;
        }
        (void)write_all(2, escaped, count);
    }
    (void)write_all(2, "\"\n", 2);
}

/* Whether the inotify events touched resolv.conf's directory entry or inode. */
static int resolv_changed(int fd)
{
    union {
        struct inotify_event event;
        char buf[1024];
    } ev;
    int changed = 0;
    ssize_t n;
    while ((n = read(fd, ev.buf, sizeof ev.buf)) > 0)
        for (size_t p = 0; p + sizeof(struct inotify_event) <= (size_t)n;) {
            struct inotify_event *e = (void *)(ev.buf + p);
            if ((e->len && !strcmp(e->name, "resolv.conf")) ||
                (e->wd == watch.inode && (e->mask & INODE_CHANGES)))
                changed = 1;
            p += sizeof *e + e->len;
        }
    return changed;
}

static void watch_event(struct loop_fd *f, uint32_t events)
{
    (void)events;
    size_t want_len;
    const char *want = dns_os_expected(&want_len);
    if (!resolv_changed(f->fd) || !want)
        return;
    char *scratch = dns_os_scratch;
    int len = dns_os_read_file(DNS_OS_RESOLV_CONF, scratch, DNS_OS_CONF_CAP);
    if (len < 0) {
        log_printf("trample: read error: %s", go_errno_text(errno));
        return;
    }
    if ((size_t)len == want_len && !memcmp(scratch, want, (size_t)len)) {
        if (watch.warned)
            log_printf("trample: resolv.conf again matches expected content");
        watch.warned = 0;
        dns_os_push_health(NULL);
        return;
    }
    uint8_t digest[sizeof watch.warned_digest];
    (void)crypto_blake2s(digest, sizeof digest, NULL, 0, scratch, (size_t)len);
    if (watch.warned && !memcmp(digest, watch.warned_digest, sizeof digest))
        return;
    memcpy(watch.warned_digest, digest, sizeof digest);
    watch.warned = 1;
    dns_os_push_health(NULL);
    log_trampled(scratch, len);
    uint64_t now = loop_now();
    if (now - watch.last_attempt >= TRAMPLE_RESET_MS)
        watch.tramples = 0;
    if (++watch.tramples >= TRAMPLE_LIMIT) {
        log_printf("trample: resolv.conf overwritten %u times, no longer attempting to replace it.",
                   watch.tramples);
        return;
    }
    watch.last_attempt = now;
    log_printf("dns: resolve.conf was trampled, setting existing config again");
    dns_os_trampled();
}

int dns_os_watch_overwritten(void)
{
    return watch.warned;
}

void dns_os_watch_pause(void)
{
    if (watch.fd.cb)
        loop_del(&watch.fd);
}

void dns_os_watch_resume(void)
{
    if (watch.fd.cb)
        (void)loop_add(&watch.fd);
}

void dns_os_watch_close(void)
{
    watch.warned = 0;
    watch.tramples = 0;
    if (watch.fd.cb) {
        loop_del(&watch.fd);
        close(watch.fd.fd);
        watch.fd.cb = NULL;
    }
}
