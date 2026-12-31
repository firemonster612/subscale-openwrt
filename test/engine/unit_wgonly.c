/* WireGuard-only paths through the public API, plus an engine adapter for
 * magiccheck's plain wireguard-go interoperability test. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/memory.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/loop.h"
#include "base/sock.h"
#include "engine/engine.h"
#include "engine_fixture.h"
#include "magic/magicsock.h"
#include <fcntl.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/time.h>
#include <unistd.h>

static struct netmap nm;
static uint8_t arena[32768], json[4096];
static struct node_private priv = {{1}};
static const char *map_file;
static struct loop_fd input;
static struct loop_timer ping_timeout;
static void done(void *ctx, const struct engine_ping_result *r)
{
    (void)ctx;
    loop_timer_stop(&ping_timeout);
    fd_printf(1, "ping %s\n", r->err[0] ? r->err : "ok");
}
static void timed_out(struct loop_timer *t)
{
    (void)t;
    engine_ping_cancel(NULL);
    fd_printf(1, "ping timeout\n");
}
static void apply(const char *s)
{
    netmap_apply(&nm, s, strlen(s));
}
static void configure(void)
{
    int fd = open(map_file, O_RDONLY);
    CHECK(fd >= 0);
    ssize_t n = read(fd, json, sizeof json - 1);
    close(fd);
    CHECK(n > 0);
    json[n] = 0;
    apply((const char *)json);
    engine_reconfig(&nm, &priv, &(struct ipn_prefs){0});
}
static void on_input(struct loop_fd *f, uint32_t events)
{
    char c;
    (void)events;
    if (read(f->fd, &c, 1) <= 0 || c == 'q')
        loop_stop();
    else if (c == 'r') {
        configure();
        fd_printf(1, "configured\n");
    } else if (c == 'p') {
        struct netaddr target;
        CHECK(!netaddr_parse(&target, "100.64.0.1"));
        loop_timer_set(&ping_timeout, 6000);
        engine_ping(&nm, &target, ENGINE_PING_ICMP, 0, done, NULL);
    }
}
int main(int argc, char **argv)
{
    (void)prctl(PR_SET_THP_DISABLE, 1, 0, 0, 0);
    netmap_init(&nm, arena, sizeof arena);
    if (argc == 3) {
        map_file = argv[1];
        CHECK(strlen(argv[2]) == 64 && !hex_decode(priv.b, argv[2], 64));
        engine_fixture_init(NULL);
        ping_timeout.cb = timed_out;
        input = (struct loop_fd){.fd = 0, .events = EPOLLIN, .cb = on_input};
        CHECK(!loop_add(&input));
        configure();
        uint16_t ports[2];
        magic_ports(ports);
        fd_printf(1, "port %u\n", ports[0]);
        CHECK(!loop_run());
        engine_close();
        CHECK(!test_memory_report());
        return 0;
    }
    /* A single configured endpoint is usable immediately, with no disco. */
    engine_fixture_init(NULL);
    int fd = sock_udp_bind(AF_INET, 0);
    CHECK(fd >= 0);
    struct sockaddr_in a;
    socklen_t len = sizeof a;
    CHECK(!getsockname(fd, (struct sockaddr *)&a, &len));
    struct timeval timeout = {.tv_sec = 1};
    CHECK(!setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout));
    char map[512];
    const struct node_public key = {{0}};
    fmt(map, sizeof map,
        "{\"Node\":{\"ID\":1},\"Peers\":[{\"ID\":2,\"IsWireGuardOnly\":true,"
        "\"Endpoints\":[\"127.0.0.1:%u\"]}]}",
        ntohs(a.sin_port));
    apply(map);
    magic_set_config(&priv, &nm);
    CHECK(!magic_send(&key, (const uint8_t *)"wg", 2));
    uint8_t got[128];
    CHECK(recv(fd, got, sizeof got, 0) == 2 && !memcmp(got, "wg", 2));
    /* Removed endpoints must not keep a trusted stale address. */
    apply("{\"PeersChanged\":[{\"ID\":2,\"IsWireGuardOnly\":true,\"Endpoints\":[]}]}");
    magic_set_config(&priv, &nm);
    CHECK(magic_send(&key, (const uint8_t *)"wg", 2) == -1);
    /* Authenticated traffic can move a WireGuard-only peer to a new UDP
     * source even when the control server still advertises the old one. */
    struct magic_src src = {
        .addr = {.family = AF_INET, .ip = {127, 0, 0, 1}, .port = ntohs(a.sin_port)}};
    apply(
        "{\"PeersChanged\":[{\"ID\":2,\"IsWireGuardOnly\":true,\"Endpoints\":[\"192.0.2.1:1\"]}]}");
    magic_set_config(&priv, &nm);
    magic_recv_activity(&key, &src);
    CHECK(!magic_send(&key, (const uint8_t *)"roam", 4));
    CHECK(recv(fd, got, sizeof got, 0) == 4 && !memcmp(got, "roam", 4));
    close(fd);
    engine_close();
    return 0;
}
