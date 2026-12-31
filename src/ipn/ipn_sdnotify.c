/* Send systemd notifications on the daemon's inherited NOTIFY_SOCKET.
 * After Tailscale feature/sdnotify, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "ipn/ipn_sdnotify.h"
#include "base/flag_env.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/sock.h"
#include "netmap/netmap.h"
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

/* The reference opens the socket once and reports each class of failure once. */
static int sdnotify_fd = -1;
static bool sdnotify_tried, sdnotify_ready_error, sdnotify_status_error;
static char sdnotify_message[2048];

static bool sdnotify_disabled(void)
{
    const char *list = flag_env_disabled_features();
    char name[FLAG_ENV_FEATURE_NAME_MAX];
    while (flag_env_next_disabled_feature(&list, name))
        if (!strcmp(name, "sdnotify"))
            return true;
    return false;
}

static bool open_notifier(void)
{
    if (sdnotify_tried)
        return sdnotify_fd >= 0;
    sdnotify_tried = true;
    const char *path = getenv("NOTIFY_SOCKET");
    if (!path || !*path || sdnotify_disabled())
        return false;
    struct stat st;
    if (!sock_unix_abstract(path) && stat(path, &st)) {
        if (errno != ENOENT)
            log_printf("systemd: systemd-notifier error: failed to stat notify socket: stat %s: %s",
                       path, go_errno_text(errno));
        return false;
    }
    struct sockaddr_un addr;
    socklen_t len = sock_unix_address(&addr, path);
    int fd = len ? socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0) : -1;
    if (fd >= 0 && connect(fd, (const struct sockaddr *)&addr, len) == 0) {
        sdnotify_fd = fd;
        return true;
    }
    int error = len ? errno : EINVAL;
    if (fd >= 0)
        close(fd);
    if (error != ENOENT)
        log_printf("systemd: systemd-notifier error: dial unixgram %s: %s: %s", path,
                   fd >= 0 || !len ? "connect" : "socket", go_errno_text(error));
    return false;
}

enum {
    SDNOTIFY_WAIT_MS = 1000
};

static void send_notification(const char *message, size_t size, bool *logged)
{
    uint64_t deadline = 0;
    while (send(sdnotify_fd, message, size, MSG_NOSIGNAL) < 0) {
        int error = errno;
        if (error == EINTR)
            continue;
        if (error == EAGAIN) {
            if (!deadline)
                deadline = loop_now() + SDNOTIFY_WAIT_MS;
            if (loop_wait_writable(sdnotify_fd, &deadline))
                continue;
        }
        if (!*logged) {
            *logged = true;
            log_printf("systemd: error notifying: write unixgram @->%s: write: %s",
                       getenv("NOTIFY_SOCKET"), go_errno_text(error));
        }
        return;
    }
}

static void send_status(size_t size)
{
    if (size < sizeof sdnotify_message)
        send_notification(sdnotify_message, size, &sdnotify_status_error);
    else if (!sdnotify_status_error) {
        sdnotify_status_error = true;
        log_printf("systemd: error notifying: status exceeds notification buffer");
    }
}

void ipn_sdnotify_ready(void)
{
    if (open_notifier())
        send_notification("READY=1", sizeof "READY=1" - 1, &sdnotify_ready_error);
}

void ipn_sdnotify_status(const char *format, ...)
{
    if (!open_notifier())
        return;
    static const char prefix[] = "STATUS=";
    size_t len = sizeof prefix - 1;
    memcpy(sdnotify_message, prefix, len);
    va_list ap;
    va_start(ap, format);
    size_t size = vfmt(sdnotify_message + len, sizeof sdnotify_message - len, format, ap);
    va_end(ap);
    send_status(len + size);
}

static size_t format_connected(const struct netmap *map)
{
    const struct nm_node *self = netmap_self(map);
    const struct nm_user *user = self ? netmap_user(map, self->user) : NULL;
    const char *login = user ? netmap_string(map, user->login) : "";
    size_t used = fmt(sdnotify_message, sizeof sdnotify_message, "STATUS=Connected; %s; ",
                      *login ? login : "<missing-profile>");
    if (!self)
        return used;
    const struct nm_prefix *first = netmap_first(map, self->addresses);
    for (const struct nm_prefix *p = first; p; p = netmap_next(map, p)) {
        if (used >= sizeof sdnotify_message - 1)
            return sizeof sdnotify_message;
        if (p != first)
            sdnotify_message[used++] = ' ';
        struct netaddr addr = prefix_addr(&p->prefix);
        if (netaddr_format(&addr, sdnotify_message + used, sizeof sdnotify_message - used))
            return sizeof sdnotify_message;
        used += strlen(sdnotify_message + used);
    }
    return used;
}

void ipn_sdnotify_connected(const struct netmap *map)
{
    if (open_notifier())
        send_status(format_connected(map));
}
