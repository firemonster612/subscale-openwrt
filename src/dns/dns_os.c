/* Compile, apply and restore the Linux DNS configuration.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "dns/dns_os.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/log.h"
#include "base/loop.h"
#include "dns/dns.h"
#include "dns/dns_os_internal.h"
#include "dns/dns_os_resolved.h"
#include "dns/dns_resolvconf.h"
#include "health/health.h"
#include "health/health_ids.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include <errno.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static struct dns_os_state os;
static int in_worker;
/* Each config is capped at 4 KiB. */
char dns_os_scratch[DNS_OS_CONF_CAP];
static char next_conf[DNS_OS_CONF_CAP];

static int select_mode(void)
{
    if (os.mode)
        return 0;
    enum dns_os_mode mode;
    if (dns_os_detect(&mode, &os.nm_incompatible))
        return -1;
    if (UTS_HAS_CLIENTMETRICS && in_worker && !os.first_mode)
        os.first_mode = (uint8_t)mode;
    if (!UTS_HAS_RESOLVED && mode == DNS_OS_RESOLVED) {
        errno = ENOTSUP;
        return -1;
    }
    os.mode = (uint8_t)mode;
    static const char *const modes[] = {
        [DNS_OS_DIRECT] = "direct",
        [DNS_OS_OPENRESOLV] = "openresolv",
        [DNS_OS_DEBIAN] = "debian-resolvconf",
        [DNS_OS_RESOLVED] = "systemd-resolved",
    };
    log_printf("dns: using \"%s\" mode", modes[mode]);
    return 0;
}

#ifndef UTS_OMIT_DNS
/* Only the loop publishes the worker's DNS transaction result. */
static void report_error(enum health_id id, const char *text, const struct timespec *failed_at)
{
    if (text && *text)
        health_set_at(id, text, failed_at);
    else
        health_clear(id);
}

void dns_os_push_health(const struct timespec *failed_at)
{
    if (in_worker)
        return;
    health_set_if(HEALTH_DNS_OVERWRITTEN, dns_os_watch_overwritten());
    if (os.direct.relabel_failed)
        health_set_at(HEALTH_DNS_RELABEL, NULL, failed_at);
    else
        health_clear(HEALTH_DNS_RELABEL);
    if (os.empty_base)
        health_set_at(HEALTH_DNS_EMPTY, NULL, failed_at);
    else
        health_clear(HEALTH_DNS_EMPTY);
    report_error(HEALTH_DNS_SET, os.set_error, failed_at);
    report_error(HEALTH_DNS_READ, os.read_error, failed_at);
    report_error(HEALTH_DNS_LEGACY, os.legacy_error, failed_at);
    dns_os_nm_health(os.nm_incompatible);
}
#endif

int dns_os_fail_set(int error, const char *format, ...)
{
    va_list ap;
    va_start(ap, format);
    vfmt(os.set_error, sizeof os.set_error, format, ap);
    va_end(ap);
    errno = error;
    return -1;
}

static int apply(const char *p, size_t n)
{
    if (os.mode == DNS_OS_DIRECT)
        return dns_os_direct_set(&os.direct, p, n);
    return dns_os_resolvconf_apply(os.mode, &os.script_installed, p, n);
}

static int base_config(char *out, size_t cap, char *failure, size_t failure_cap)
{
    if (cap < 2 || select_mode())
        return -1;
    out[0] = 0;
    if (os.mode == DNS_OS_DIRECT || os.mode == DNS_OS_RESOLVED)
        return dns_os_direct_base(out, cap, failure, failure_cap);
    return dns_os_resolvconf_base(os.mode, out, cap);
}

int dns_os_base(char *out, size_t cap)
{
    return base_config(out, cap, NULL, 0);
}

int dns_os_probe_resolved(void)
{
    return select_mode() ? -1 : dns_os_is_resolved();
}

void dns_os_start_watch(void)
{
    if (!in_worker && os.mode == DNS_OS_DIRECT)
        dns_os_watch_start();
}

static int set_compiled(size_t len)
{
    if (len == os.want_len && os.have_config && (!len || !memcmp(next_conf, os.want, len)))
        return 0;
    if (select_mode())
        return -1;
    /* A failed direct write leaves resolv.conf unknown: stop trample checks until one succeeds. */
    if (os.mode == DNS_OS_DIRECT)
        os.want_len = 0;
    os.set_error[0] = 0;
    if (apply(next_conf, len)) {
        os.have_config = 0;
        if (!*os.set_error)
            return dns_os_fail_set(errno, "%s", go_errno_text(errno));
        return -1;
    }
    memcpy(os.want, next_conf, len);
    os.want_len = len;
    os.have_config = 1;
    os.active = len != 0;
    dns_os_start_watch();
    return 0;
}

static int set_resolved(const struct dns_config *c, int restart)
{
    os.base[0] = os.set_error[0] = 0;
    int result = dns_resolved_set(c, restart);
    os.have_config = !result;
    os.active = c && c->accept_dns != DNS_ACCEPT_OFF;
    return result;
}

static int set_os(const struct dns_config *c, int restart, const char **failure)
{
    if (UTS_HAS_RESOLVED) {
        if (select_mode())
            return -1;
        if (os.mode == DNS_OS_RESOLVED) {
            *failure = os.set_error;
            return set_resolved(c, restart);
        }
    }
    char *base = NULL;
    if (dns_resolvconf_needs_base(c)) {
        os.read_error[0] = 0;
        if (base_config(dns_os_scratch, sizeof dns_os_scratch, os.read_error,
                        sizeof os.read_error) < 0) {
            int error = errno;
            if (!*os.read_error)
                fmt_copy(os.read_error, sizeof os.read_error, go_errno_text(error));
            *failure = os.read_error;
            errno = error;
            return -1;
        }
        base = dns_os_scratch;
    }
    int len = dns_resolvconf_compile(next_conf, sizeof next_conf, c, base);
    if (len < 0 && c && c->exit_dns_unavailable) {
        /* Keep the exit proxy installed even when search domains do not fit. */
        struct dns_config minimal = *c;
        minimal.search = (struct dns_search_ref){0};
        len = dns_resolvconf_compile(next_conf, sizeof next_conf, &minimal, NULL);
    }
    if (len < 0) {
        if (errno == ENODATA) {
            os.empty_base = 1;
            *failure = "no upstream resolvers in OS base config";
            log_printf("dns: no upstream resolvers in OS base config; not taking over DNS");
        }
        return -1;
    }
    if (base)
        memcpy(os.base, base, sizeof os.base);
    else
        os.base[0] = 0;
    *failure = os.set_error;
    return set_compiled((size_t)len);
}

static int set_config(const struct dns_config *c, int restart)
{
    const char *failure = NULL;
    int result = set_os(c, restart, &failure), error = errno;
    os.error = result ? error : 0;
    const char *legacy = "";
    if (result)
        legacy = failure && *failure ? failure : go_errno_text(error);
    else
        os.empty_base = 0;
    fmt_copy(os.legacy_error, sizeof os.legacy_error, legacy);
    dns_os_push_health(NULL);
    errno = error;
    return result;
}

int dns_os_set(const struct dns_config *c)
{
    return set_config(c, 0);
}

const char *dns_os_cached_base(void)
{
    return os.base;
}

int dns_os_settled(void)
{
    return os.have_config && !os.want_len && !os.error &&
        !(UTS_HAS_RESOLVED && os.mode == DNS_OS_RESOLVED && os.active);
}

int dns_os_apply_error(void)
{
    return os.error;
}

static void reconfigure(const struct netmap *nm, int restart)
{
    const struct dns_config *config = nm ? dns_os_policy() : NULL;
    struct dns_config standalone;
    if (nm && !config) {
        /* The engine has already applied exit policy. Without it, build just
         * the data OS configuration needs, excluding peer hosts. */
        static struct netmap_view view;
        static uint8_t mem[16384];
        const struct netmap *peerless = netmap_view_without_peers(&view, nm);
        if (dns_config_from_netmap(&standalone, peerless, DNS_ACCEPT_ON, mem, sizeof mem)) {
            os.error = EOVERFLOW;
            fmt_copy(os.legacy_error, sizeof os.legacy_error, go_errno_text(os.error));
            log_printf("dns: Set: resolver configuration too large");
            return;
        }
        config = &standalone;
    }
    (void)set_config(config, restart);
    if (os.error && os.mode != DNS_OS_RESOLVED)
        log_printf("dns: Set: %s", go_errno_text(os.error));
}

const char *dns_os_expected(size_t *len)
{
    *len = os.want_len;
    return os.active && os.want_len ? os.want : NULL;
}

void dns_os_trampled(void)
{
    os.have_config = 0;
    if (dns_os_queue_reapply())
        return;
    memcpy(next_conf, os.want, os.want_len);
    if (set_compiled(os.want_len))
        log_printf("dns: error setting DNS config: %s", go_errno_text(errno));
    dns_os_push_health(NULL);
}

static void close_config(void)
{
    dns_os_watch_close();
    os.error = os.empty_base = 0;
    os.read_error[0] = os.legacy_error[0] = 0;
    if (os.mode == DNS_OS_DIRECT) {
        (void)unlink("/etc/resolv.tailscale.conf");
        if (dns_os_direct_restore(&os.direct))
            log_printf("dns: close: %s", go_errno_text(errno));
    } else if (os.mode != DNS_OS_UNSET) {
        if (UTS_HAS_RESOLVED && os.mode == DNS_OS_RESOLVED)
            dns_resolved_close();
        else
            dns_os_resolvconf_close(os.mode, &os.script_installed);
    }
    os.set_error[0] = 0;
    os.mode = DNS_OS_UNSET;
    os.nm_incompatible = 0;
    os.active = os.have_config = os.script_installed = os.direct.rename_broken = 0;
    os.want_len = 0;
    dns_os_push_health(NULL);
}

#ifndef UTS_OMIT_DNS
int dns_os_cleanup(const char *tun)
{
    static const char resolved_unsupported[] =
        "tailscaled was built without DNS \"systemd-resolved\" support";
    dns_resolved_interface(tun);
    if (!select_mode()) {
        close_config();
        return 0;
    }
    const char *omitted = !UTS_HAS_RESOLVED && errno == ENOTSUP ? resolved_unsupported : NULL;
    log_printf("creating dns cleanup: %s", omitted ? omitted : go_errno_text(errno));
    return omitted != NULL;
}
#endif

const struct dns_os_state *dns_os_job_apply(const struct netmap *nm, enum dns_os_action action)
{
    in_worker = 1;
    if (UTS_HAS_CLIENTMETRICS && action != DNS_OS_RESTORE && !os.first_mode)
        os.first_mode = os.mode;
    if (action == DNS_OS_RESTORE)
        close_config();
    else if (UTS_HAS_RESOLVED && nm && !os.mode && !select_mode() && os.mode == DNS_OS_RESOLVED) {
        /* Let the daemon install its restart watch before the first SetDNS. */
        os.error = 0;
        os.legacy_error[0] = 0;
    } else
        reconfigure(nm, action == DNS_OS_RESYNC);
    if (UTS_HAS_HEALTH && (os.error || os.direct.relabel_failed))
        os.failed_at = loop_wall_clock();
    return &os;
}

int dns_os_is_resolved(void)
{
    return os.mode == DNS_OS_RESOLVED;
}

void dns_os_publish(const struct dns_os_state *state)
{
    if (UTS_HAS_CLIENTMETRICS && !os.first_mode) {
        switch (state->first_mode) {
        case DNS_OS_DIRECT:
            metric_gauge(DNS_MODE_DIRECT, 1);
            break;
        case DNS_OS_OPENRESOLV:
            metric_gauge(DNS_MODE_OPENRESOLV, 1);
            break;
        case DNS_OS_DEBIAN:
            metric_gauge(DNS_MODE_DEBIAN, 1);
            break;
        case DNS_OS_RESOLVED:
            metric_gauge(DNS_MODE_RESOLVED, 1);
            break;
        default:
            break;
        }
    }
    os = *state;
    dns_os_push_health(&os.failed_at);
    dns_os_use_config(dns_os_policy());
}
