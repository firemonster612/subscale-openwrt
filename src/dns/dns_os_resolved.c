/* Apply one resolve1 configuration in the DNS worker. Ported from Tailscale net/dns,
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "dns/dns_os_resolved.h"
#include "base/go_errno.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/sd_bus.h"
#include "dns/dns_os_internal.h"
#include "dns/dns_os_resolved_internal.h"
#include <errno.h>
#include <net/if.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

static const char *resolved_tun;

void dns_resolved_interface(const char *tun)
{
    resolved_tun = tun;
}

enum resolved_method {
    LINK_DNS,
    LINK_DOMAINS,
    LINK_DEFAULT_ROUTE,
    LINK_LLMNR,
    LINK_MDNS,
    LINK_DNSSEC,
    LINK_DOT,
    FLUSH,
    REVERT
};

static const struct {
    const char *name, *failure;
} methods[] = {
    [LINK_DNS] = {"SetLinkDNS", "setLinkDNS: "},
    [LINK_DOMAINS] = {"SetLinkDomains", "setLinkDomains: "},
    [LINK_DEFAULT_ROUTE] = {"SetLinkDefaultRoute", "setLinkDefaultRoute: "},
    [LINK_LLMNR] = {"SetLinkLLMNR", "[v1] failed to disable LLMNR: "},
    [LINK_MDNS] = {"SetLinkMulticastDNS", "[v1] failed to disable mdns: "},
    [LINK_DNSSEC] = {"SetLinkDNSSEC", "[v1] failed to disable DNSSEC: "},
    [LINK_DOT] = {"SetLinkDNSOverTLS", "[v1] failed to disable DoT: "},
    [FLUSH] = {"FlushCaches", "failed to flush resolved DNS cache: "},
    [REVERT] = {"RevertLink", "[v1] RevertLink: "},
};

struct resolved_request {
    sd_bus *bus;
    const struct dns_config *config;
    uint64_t deadline;
    struct dns_resolved_plan plan;
    int32_t link;
    bool without_reverse;
};

static int arguments(sd_bus_message *msg, const struct resolved_request *req,
                     enum resolved_method method)
{
    const struct sd_bus_api *api = sd_bus_load();
    if (method == FLUSH)
        return 0;
    if (method == LINK_DEFAULT_ROUTE)
        return api->message_append(msg, "ib", req->link, !req->plan.split);
    if (method >= LINK_LLMNR && method <= LINK_DOT)
        return api->message_append(msg, "is", req->link, "no");
    int ret = api->message_append(msg, "i", req->link);
    if (ret < 0 || method == REVERT)
        return ret;
    ret = api->message_open_container(msg, 'a', method == LINK_DNS ? "(iay)" : "(sb)");
    if (ret < 0)
        return ret;
    if (method == LINK_DNS)
        ret = dns_resolved_servers(msg, req->config, req->plan);
    else
        ret = dns_resolved_domains(msg, req->config, req->plan, req->without_reverse);
    return ret < 0 ? ret : api->message_close_container(msg);
}

static int call(const struct resolved_request *req, enum resolved_method method, sd_bus_error *err)
{
    const struct sd_bus_api *api = sd_bus_load();
    uint64_t now = loop_now_us();
    if (now >= req->deadline)
        return -ETIMEDOUT;
    sd_bus_message *msg = NULL;
    int ret = api->message_new_method_call(req->bus, &msg, DNS_RESOLVED_SERVICE, DNS_RESOLVED_PATH,
                                           DNS_RESOLVED_MANAGER, methods[method].name);
    if (ret >= 0)
        ret = arguments(msg, req, method);
    if (ret >= 0) {
        now = loop_now_us();
        ret = now >= req->deadline ? -ETIMEDOUT
                                   : api->call(req->bus, msg, req->deadline - now, err, NULL);
    }
    api->message_unref(msg);
    return ret;
}

static const char *error_text(int ret, const sd_bus_error *err)
{
    if (ret == -ETIMEDOUT &&
        (!err->name || !strcmp(err->name, "org.freedesktop.DBus.Error.NoReply")))
        return "context deadline exceeded";
    if (err->message && *err->message)
        return err->message;
    return err->name ? err->name : go_errno_text(-ret);
}

static int fail_set(int ret, const char *prefix, const char *error, int restart)
{
    const char *what = restart ? "systemd-resolved" : "resolved";
    log_printf("dns: failed to configure %s: %s%s", what, prefix, error);
    if (!restart)
        log_printf("dns: Set: %s%s", prefix, error);
    return dns_os_fail_set(-ret, "%s%s", prefix, error);
}

static int set_config(struct resolved_request *req, int restart)
{
    const struct sd_bus_api *api = sd_bus_load();
    for (enum resolved_method method = LINK_DNS; method <= FLUSH; method++) {
        sd_bus_error err = {0};
        int ret = call(req, method, &err);
        if (method == LINK_DOMAINS && ret < 0 &&
            !strcmp(error_text(ret, &err), "Argument list too long")) {
            api->error_free(&err);
            req->without_reverse = true;
            ret = call(req, method, &err);
        }
        if (ret < 0) {
            const char *error = error_text(ret, &err);
            if (method == LINK_DEFAULT_ROUTE && err.name &&
                !strcmp(err.name, "org.freedesktop.DBus.Error.UnknownMethod"))
                log_printf("dns: [v1] failed to set SetLinkDefaultRoute: %s", error);
            else if (method >= LINK_LLMNR)
                log_printf("dns: %s%s", methods[method].failure, error);
            else {
                int failed = fail_set(ret, methods[method].failure, error, restart);
                api->error_free(&err);
                return failed;
            }
        }
        api->error_free(&err);
    }
    return 0;
}

static int open_bus(struct resolved_request *req)
{
    const struct sd_bus_api *api = sd_bus_load();
    if (!api || api->open_system(&req->bus) < 0)
        return -ENOTCONN;
    req->deadline = loop_now_us() + DNS_RESOLVED_TIMEOUT_US;
    return 0;
}

int dns_resolved_set(const struct dns_config *config, int restart)
{
    struct resolved_request req = {.config = config, .plan = dns_resolved_plan(config)};
    if (restart) {
        if (!req.plan.proxy && !req.plan.servers.off && (!config || !config->search.off))
            return 0;
        log_printf("dns: systemd-resolved restarted, syncing DNS config");
    }
    int ret = open_bus(&req);
    if (ret < 0)
        return fail_set(ret, "", "resolved DBus does not have a connection", restart);
    req.link = resolved_tun ? (int32_t)if_nametoindex(resolved_tun) : 0;
    if (!req.link) {
        sd_bus_load()->unref(req.bus);
        return fail_set(-ENODEV, "", "route ip+net: no such network interface", restart);
    }
    int result = set_config(&req, restart);
    int error = errno;
    sd_bus_load()->unref(req.bus);
    errno = error;
    return result;
}

void dns_resolved_close(void)
{
    struct resolved_request req = {.link =
                                       resolved_tun ? (int32_t)if_nametoindex(resolved_tun) : 0};
    if (!req.link || open_bus(&req) < 0)
        return;
    const struct sd_bus_api *api = sd_bus_load();
    sd_bus_error err = {0};
    int ret = call(&req, REVERT, &err);
    if (ret < 0)
        log_printf("dns: %s%s", methods[REVERT].failure, error_text(ret, &err));
    api->error_free(&err);
    api->unref(req.bus);
}
