/* A peer-only update retries initial PeerAPI and LAN netlink failures. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../prefs/routes_fixture.h"
#include "../support/wrap.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/loop.h"
#include "base/netlink.h"
#include "conn/conn.h"
#include "engine/engine.h"
#include "ipn/ipn.h"
#include "peerapi/peerapi.h"
#include <errno.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static const struct control_cb *control;
static struct netmap map;
static uint8_t arena[8192];
static bool fail_bind, fail_scan;
static unsigned scans;

int __wrap_control_start(const struct control_opts *opts, const struct control_cb *cb, void *ctx)
{
    (void)opts;
    (void)ctx;
    control = cb;
    return 0;
}
WRAP_STUB(control_start);

int bind(int fd, const struct sockaddr *addr, socklen_t len)
{
    if (fail_bind && addr->sa_family == AF_INET &&
        ((const struct sockaddr_in *)(const void *)addr)->sin_addr.s_addr == htonl(0x7f000002)) {
        errno = EADDRNOTAVAIL;
        return -1;
    }
    return (int)syscall(SYS_bind, fd, addr, len);
}

ssize_t sendto(int fd, const void *buf, size_t len, int flags, const struct sockaddr *addr,
               socklen_t addrlen)
{
    if (addr && addr->sa_family == AF_NETLINK && len >= sizeof(struct nlmsghdr) &&
        ((const struct nlmsghdr *)buf)->nlmsg_type == RTM_GETADDR) {
        scans++;
        if (fail_scan) {
            errno = EIO;
            return -1;
        }
    }
    return (ssize_t)syscall(SYS_sendto, fd, buf, len, flags, addr, addrlen);
}

static void publish(const char *json, bool narrow)
{
    netmap_apply(&map, json, strlen(json));
    const struct control_status st = {
        .logged_in = 1, .nm = &map, .changes = netmap_take_changes(&map)};
    CHECK(netmap_changes_narrow(&st.changes) == narrow);
    control->status(NULL, &st);
}

int main(void)
{
    static const struct engine_cb engine_cb = {
        .status = ipn_engine_status,
        .endpoints = ipn_engine_endpoints,
        .netinfo = ipn_engine_netinfo,
        .peerapi_port = peerapi_port,
    };
    static const struct ipn_service services[] = {
        {NULL, peerapi_reconfig, peerapi_services, peerapi_retry_pending}, {0}};
    static const struct ipn_cb ipn_cb = {.services = services};
    CHECK(!loop_init());
    CHECK(!engine_init(NULL, 0, &engine_cb));
    conn_init("lo");
    CHECK(!ipn_init("mem:", 0, &ipn_cb));
    /* An advertised exit route makes the filter shrink it around a fresh LAN scan. */
    struct ipn_prefs prefs = {.want_running = 1, .routes_slot = IPN_ROUTES_INPUT};
    routes_fixture_set(&prefs, "[\"0.0.0.0/0\",\"::/0\"]");
    CHECK(!ipn_start(&prefs, NULL));
    static uint8_t nks[CONTROL_NKS_MAX];
    struct control_login_keys keys = {.nks = nks, .nks_cap = sizeof nks};
    const struct control_login_attempt attempt = {0};
    CHECK(control->login_keys(NULL, &attempt, &keys) == CONTROL_KEYS_SEND);
    control->login_accepted(NULL, 0);
    char key[65], full[512];
    hex_encode(key, keys.node.b, sizeof keys.node.b);
    fmt(full, sizeof full,
        "{\"Node\":{\"ID\":1,\"MachineAuthorized\":true,\"Key\":\"nodekey:%s\","
        "\"Addresses\":[\"127.0.0.2/32\"],\"AllowedIPs\":[\"0.0.0.0/0\"]},\"Peers\":[{\"ID\":2}]}",
        key);
    netmap_init(&map, arena, sizeof arena);
    struct netaddr self = {.family = AF_INET, .ip = {127, 0, 0, 2}};

    fail_bind = true;
    publish(full, false);
    CHECK(scans == 1 && !peerapi_port(&self));
    fail_bind = false;
    publish("{\"OnlineChange\":{\"2\":true}}", true);
    CHECK(peerapi_port(&self));

    unsigned before = scans;
    fail_scan = true;
    publish("{\"Domain\":\"example.com\"}", false);
    publish("{\"OnlineChange\":{\"2\":false}}", true);
    CHECK(scans == before + 2);
    fail_scan = false;
    publish("{\"PeersChangedPatch\":[{\"NodeID\":2,\"DERPRegion\":1}]}", true);
    CHECK(scans == before + 3);
    publish("{\"OnlineChange\":{\"2\":true}}", true);
    CHECK(scans == before + 3);
    ipn_shutdown();
    engine_close();
    return 0;
}
