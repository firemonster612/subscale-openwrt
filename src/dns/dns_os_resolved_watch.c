/* Watch systemd-resolved's D-Bus owner on the daemon loop and reapply after a restart.
 * Ported from Tailscale net/dns, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/go_errno.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/sd_bus.h"
#include "dns/dns_os_resolved.h"
#include "dns/dns_os_resolved_internal.h"
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

static struct {
    sd_bus *bus;
    struct loop_fd fd;
    struct loop_timer timer;
    void (*reapply)(int restarted);
    uint64_t install_deadline;
    unsigned failures;
    bool watching_fd;
} watcher;

static void drive(void);
static void connect_bus(void);

static void tick(struct loop_timer *t)
{
    t->when = 0;
    if (watcher.bus)
        drive();
    else
        connect_bus();
}

static void disconnect(void)
{
    if (watcher.bus) {
        if (watcher.watching_fd)
            loop_del(&watcher.fd);
        watcher.watching_fd = false;
        watcher.bus = sd_bus_load()->unref(watcher.bus);
    }
    loop_timer_stop(&watcher.timer);
}

static void release_initial(void)
{
    if (watcher.install_deadline) {
        watcher.install_deadline = 0;
        watcher.reapply(0);
    }
}

static void connection_failed(int ret)
{
    log_printf("dns: dbus connection error: %s", go_errno_text(-ret));
    disconnect();
    release_initial();
    loop_timer_set(&watcher.timer, loop_backoff(&watcher.failures, DNS_RESOLVED_RECONNECT_MS));
}

static int owner_changed(sd_bus_message *msg, void *ctx, sd_bus_error *error)
{
    (void)ctx;
    (void)error;
    const char *name, *old, *owner;
    if (sd_bus_load()->message_read(msg, "sss", &name, &old, &owner) > 0 &&
        !strcmp(name, DNS_RESOLVED_SERVICE) && *owner)
        watcher.reapply(1);
    return 0;
}

static int installed(sd_bus_message *msg, void *ctx, sd_bus_error *error)
{
    (void)ctx;
    (void)error;
    const sd_bus_error *err = sd_bus_load()->message_get_error(msg);
    if (err)
        log_printf("dns: [v1] Setting DBus signal filter failed: %s",
                   err->message ? err->message : err->name);
    else
        log_printf("dns: [v1] dbus connected");
    bool initial = watcher.install_deadline != 0;
    release_initial();
    if (!initial && !err)
        watcher.reapply(0);
    watcher.failures = 0;
    return 0;
}

static void fd_ready(struct loop_fd *f, uint32_t events)
{
    (void)f;
    (void)events;
    drive();
}

static int refresh_events(const struct sd_bus_api *api)
{
    int poll_events = api->get_events(watcher.bus);
    if (poll_events < 0)
        return poll_events;
    /* Linux poll and epoll use the same bits for readable and writable. */
    uint32_t events = (uint32_t)poll_events & (EPOLLIN | EPOLLOUT);
    return watcher.fd.events == events || !loop_mod(&watcher.fd, events) ? 0 : -errno;
}

static void arm_timer(const struct sd_bus_api *api, bool buffered)
{
    uint64_t deadline;
    if (api->get_timeout(watcher.bus, &deadline) < 0)
        deadline = UINT64_MAX;
    if (watcher.install_deadline && watcher.install_deadline < deadline)
        deadline = watcher.install_deadline;
    uint64_t now = loop_now_us();
    if (buffered || deadline != UINT64_MAX)
        loop_timer_set(&watcher.timer,
                       buffered || deadline <= now ? 0 : (deadline - now + 999) / 1000);
    else
        loop_timer_stop(&watcher.timer);
}

static void drive(void)
{
    const struct sd_bus_api *api = sd_bus_load();
    int ret = 0;
    /* A burst of unrelated system bus traffic must yield back to the daemon loop. */
    for (unsigned n = 0; n < 16; n++) {
        ret = api->process(watcher.bus, NULL);
        if (ret <= 0)
            break;
    }
    bool buffered = ret > 0;
    if (ret >= 0)
        ret = refresh_events(api);
    if (ret < 0) {
        connection_failed(ret);
        return;
    }
    if (watcher.install_deadline && loop_now_us() >= watcher.install_deadline) {
        connection_failed(-ETIMEDOUT);
        return;
    }
    arm_timer(api, buffered);
}

static void connect_bus(void)
{
    const struct sd_bus_api *api = sd_bus_load();
    int ret = api->open_system(&watcher.bus);
    if (ret >= 0)
        ret = api->set_method_call_timeout(watcher.bus, DNS_RESOLVED_TIMEOUT_US);
    if (ret >= 0)
        ret = api->add_match_async(
            watcher.bus, NULL,
            "type='signal',sender='org.freedesktop.DBus',path='/org/freedesktop/DBus',"
            "interface='org.freedesktop.DBus',member='NameOwnerChanged',arg0='" DNS_RESOLVED_SERVICE
            "'",
            owner_changed, installed, NULL);
    if (ret >= 0)
        ret = api->get_fd(watcher.bus);
    if (ret >= 0) {
        watcher.fd = (struct loop_fd){.fd = ret, .events = EPOLLIN, .cb = fd_ready};
        ret = loop_add(&watcher.fd) ? -errno : 0;
        watcher.watching_fd = ret == 0;
    }
    if (ret < 0) {
        connection_failed(ret);
        return;
    }
    drive();
}

void dns_resolved_watch(void (*reapply)(int restarted))
{
    if (watcher.reapply)
        return;
    watcher.reapply = reapply;
    if (!sd_bus_load()) {
        reapply(0);
        return;
    }
    watcher.timer.cb = tick;
    watcher.install_deadline = loop_now_us() + DNS_RESOLVED_TIMEOUT_US;
    connect_bus();
}

int dns_resolved_waiting(void)
{
    return watcher.install_deadline != 0;
}

void dns_resolved_unwatch(void)
{
    disconnect();
    memset(&watcher, 0, sizeof watcher);
}
