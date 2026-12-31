/* Check whether a NetworkManager-owned resolved stub can be configured through NM.
 * After Tailscale net/dns/manager_linux.go. Copyright (c) Tailscale Inc &
 * contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/feature.h"
#include "base/sd_bus.h"
#include "dns/dns_os_internal.h"
#include "health/health.h"
#include "health/health_ids.h"
#include <errno.h>
#include <stddef.h>
#include <string.h>

static const char nm_service[] = "org.freedesktop.NetworkManager";
static const char nm_path[] = "/org/freedesktop/NetworkManager";
static const char dns_path[] = "/org/freedesktop/NetworkManager/DnsManager";
static const char dns_iface[] = "org.freedesktop.NetworkManager.DnsManager";
enum {
    NM_CALL_TIMEOUT_US = 1000000
};

static int ping(const struct sd_bus_api *a, sd_bus *bus)
{
    sd_bus_message *request = NULL;
    int r = a->message_new_method_call(bus, &request, nm_service, dns_path,
                                       "org.freedesktop.DBus.Peer", "Ping");
    if (r >= 0)
        r = a->call(bus, request, NM_CALL_TIMEOUT_US, NULL, NULL);
    a->message_unref(request);
    return r >= 0;
}

static int property(const struct sd_bus_api *a, sd_bus *bus, const char *path, const char *iface,
                    const char *name, sd_bus_message **reply)
{
    sd_bus_message *request = NULL;
    int r = a->message_new_method_call(bus, &request, nm_service, path,
                                       "org.freedesktop.DBus.Properties", "Get");
    if (r >= 0)
        r = a->message_append(request, "ss", iface, name);
    if (r >= 0)
        r = a->call(bus, request, NM_CALL_TIMEOUT_US, NULL, reply);
    a->message_unref(request);
    return r;
}

static int incompatible(const struct sd_bus_api *a, sd_bus *bus)
{
    if (!ping(a, bus))
        return 0;
    sd_bus_message *reply = NULL;
    const char *value;
    int r = property(a, bus, nm_path, nm_service, "Version", &reply);
    if (r >= 0)
        r = a->message_read(reply, "v", "s", &value);
    int outside = r > 0 && (strverscmp(value, "1.26.0") < 0 || strverscmp(value, "1.26.5") > 0);
    a->message_unref(reply);
    if (r <= 0)
        return r ? r : -EPROTO;
    if (!outside)
        return 0;
    reply = NULL;
    r = property(a, bus, dns_path, dns_iface, "Mode", &reply);
    int resolved = r >= 0 && a->message_read(reply, "v", "s", &value) > 0 &&
        !strcmp(value, "systemd-resolved");
    a->message_unref(reply);
    return resolved;
}

int dns_os_nm_incompatible(void)
{
    if (!UTS_HAS_DNS)
        return 0;
    const struct sd_bus_api *a = sd_bus_load();
    sd_bus *bus = NULL;
    if (!a || a->open_system(&bus) < 0)
        return 0;
    int result = incompatible(a, bus);
    a->unref(bus);
    return result;
}

void dns_os_nm_health(int incompatible)
{
    static const char message[] =
        "systemd-resolved and NetworkManager are wired together incorrectly; MagicDNS will "
        "probably not work. For more info, see https://tailscale.com/s/resolved-nm";
    if (incompatible)
        health_set(HEALTH_DNS_MANAGER, message);
    else
        health_clear(HEALTH_DNS_MANAGER);
}
