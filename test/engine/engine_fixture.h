/* Engine set-up for engine tests: the engine with no-op callbacks, and node keys as
 * netmap JSON spells them. */
#ifndef SUBSCALE_TEST_ENGINE_FIXTURE_H
#define SUBSCALE_TEST_ENGINE_FIXTURE_H
#include "../support/check.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/netlink.h"
#include "crypto/crypto.h"
#include "crypto/key_private.h"
#include "engine/engine.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <unistd.h>

static inline void engine_fixture_status(unsigned live_peers, unsigned live_derps)
{
    (void)live_peers;
    (void)live_derps;
}
static inline void engine_fixture_endpoints(const struct tailcfg_endpoint *eps, size_t n)
{
    (void)eps;
    (void)n;
}
static inline void engine_fixture_netinfo(const char *json)
{
    (void)json;
}
/* An engine_ping callback for pings whose result the test does not read. */
static inline void engine_fixture_ping_done(void *ctx, const struct engine_ping_result *r)
{
    (void)ctx;
    (void)r;
}
/* Start the event loop, then the engine with no-op callbacks on tun (NULL: userspace). */
static inline void engine_fixture_init(const char *tun)
{
    static const struct engine_cb cb = {
        .status = engine_fixture_status,
        .endpoints = engine_fixture_endpoints,
        .netinfo = engine_fixture_netinfo,
    };
    CHECK(!loop_init());
    CHECK(!engine_init(tun, 0, &cb));
}
/* The public key of priv, and its "nodekey:<hex>" text for netmap JSON. */
static inline void engine_fixture_node_key(const struct node_private *priv, struct node_public *pub,
                                           char text[KEY_NODE_TEXT_MAX])
{
    key_node_public(pub, priv);
    key_node_text(text, pub);
}
/* Whether the kernel answers policy-rule queries. QEMU user-mode cannot translate
 * RTM_GETRULE, so a test that needs the router's real rules prints why it skips and
 * returns; the native gate still runs it against the real kernel. */
static inline int engine_fixture_policy_routes(const char *what)
{
    int fd;
    int error = netlink_open(&fd);
    CHECK(!error);
    struct nlmsghdr *h = netlink_message(RTM_GETRULE, NLM_F_DUMP, sizeof(struct fib_rule_hdr));
    struct fib_rule_hdr *rule = NLMSG_DATA(h);
    rule->family = AF_INET;
    error = netlink_exchange(fd, NULL, NULL);
    close(fd);
    if (error == EOPNOTSUPP) {
        fd_printf(1, "SKIP %s: QEMU lacks RTM_GETRULE; covered by native units\n", what);
        return 0;
    }
    CHECK(!error);
    return 1;
}
#endif
