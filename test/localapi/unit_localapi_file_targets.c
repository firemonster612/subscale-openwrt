/* Large file-targets replies survive slow readers and stream past 4 MiB, and one begun before
 * the netmap grows goes on with the new targets. */
#define _GNU_SOURCE
#include "../support/scratch.h"
#include "../support/wrap.h"
#include "base/fmt.h"
#include "base/key.h"
#include "base/lit.h"
#include "ipn/ipn.h"
#include "ipn/ipn_state.h"
#include "localapi/localapi.h"
#include "localapi_client.h"
#include "netmap/netmap.h"

static struct netmap map;
static uint8_t arena[NETMAP_STORE_BYTES];
static int pause_reply, paused_fd = -1;

ssize_t __real_send(int fd, const void *data, size_t len, int flags);
ssize_t __wrap_send(int fd, const void *data, size_t len, int flags)
{
    if (pause_reply && fd == paused_fd) {
        errno = EAGAIN;
        return -1;
    }
    if (pause_reply && len >= 5 && !memcmp(data, "HTTP/", 5)) {
        const char *end = memmem(data, len, "\r\n\r\n", 4);
        CHECK(end && paused_fd == -1);
        len = (size_t)(end + 4 - (const char *)data);
        paused_fd = fd;
    }
    return __real_send(fd, data, len, flags);
}
WRAP_STUB(send);

enum target_change {
    TARGETS_LARGE,
    TARGETS_ORIGINAL,
    TARGETS_REMOVE,
    TARGETS_RENAME
};

const struct netmap *__wrap_ipn_netmap(void)
{
    return &map;
}
WRAP_STUB(ipn_netmap);

enum ipn_state __wrap_ipn_state(void)
{
    return IPN_RUNNING;
}
WRAP_STUB(ipn_state);

static void feed(const char *text, size_t len)
{
    CHECK(!netmap_feed(&map, (const uint8_t *)text, len));
}

static void load_map(unsigned peers, enum target_change change)
{
    static char routes[48 * 1024];
    size_t used = 0, short_routes = 0;
    for (unsigned i = 0; i < 1000; i++) {
        used += fmt(routes + used, sizeof routes - used,
                    "%s\"2001:db8:ffff:ffff:ffff:ffff:ffff:%x/128\"", i ? "," : "", i);
        if (i == 29)
            short_routes = used;
    }
    CHECK(used < sizeof routes);
    netmap_init(&map, arena, sizeof arena);
    feed(LIT("{\"Node\":{\"ID\":1,\"User\":1,\"Addresses\":[\"100.64.0.1/32\"],"
             "\"CapMap\":{\"https://tailscale.com/cap/file-sharing\":[]}},\"Peers\":["));
    for (unsigned i = 2; i < peers + 2; i++) {
        if (i == 3 && change == TARGETS_REMOVE)
            continue;
        unsigned name = i == 3 && change == TARGETS_RENAME ? 1 : i;
        struct node_public key = {{(uint8_t)i}};
        char key_text[KEY_NODE_TEXT_MAX], head[256];
        key_node_text(key_text, &key);
        size_t n = fmt(head, sizeof head,
                       "%s{\"ID\":%u,\"User\":1,\"Name\":\"peer%03u.ts.net.\",\"Key\":\"%s\","
                       "\"Addresses\":[\"100.64.0.%u/32\"],\"Hostinfo\":{"
                       "\"Services\":[{\"Proto\":\"peerapi4\",\"Port\":1234}],\"RoutableIPs\":[",
                       i > 2 ? "," : "", i, name, key_text, i);
        CHECK(n < sizeof head - 1);
        feed(head, n);
        feed(routes, change != TARGETS_LARGE && i < 4 ? short_routes : used);
        feed(LIT("]}}"));
    }
    feed(LIT("]}"));
    CHECK(netmap_end(&map) == 1);
}

static int start(const char *path)
{
    char reply[1024];
    int fd = localapi_test_dial(path, 0);
    localapi_test_until(fd, "GET /localapi/v0/file-targets HTTP/1.0\r\n\r\n", "\r\n\r\n", reply,
                        sizeof reply);
    CHECK_ROW(reply, !strncmp(reply, "HTTP/1.0 200 OK\r\n", 17));
    return fd;
}

static void last_target_changes(const char *path, enum target_change change)
{
    static char reply[64 * 1024];
    load_map(3, TARGETS_ORIGINAL);
    pause_reply = 1;
    int fd = start(path);
    CHECK(paused_fd >= 0);
    load_map(3, change);
    pause_reply = 0;
    paused_fd = -1;
    size_t n = loop_drive_recv(fd, reply, sizeof reply - 1);
    reply[n] = 0;
    const char *first = strstr(reply, "\"ID\":2,");
    const char *last = strstr(reply, "\"ID\":3,");
    const char *next = strstr(reply, "\"ID\":4,");
    CHECK(first && last && first < last && next && last < next);
    CHECK(!strstr(first + 1, "\"ID\":2,") && !strstr(last + 1, "\"ID\":3,"));
    CHECK(n >= 2 && !memcmp(reply + n - 2, "]\n", 2));
    CHECK(!close(fd));
}

int main(void)
{
    if (NETMAP_MAX_PEERS < 104)
        return 0;
    char dir[64], path[96], buf[4096];
    scratch_dir(dir, sizeof dir, "localapi-targets");
    fmt(path, sizeof path, "%s/api", dir);
    CHECK(!loop_init() && !localapi_listen(path));
    load_map(8, TARGETS_LARGE);
    int held[] = {start(path), start(path), start(path)};
    load_map(104, TARGETS_LARGE);
    int large = start(path);
    for (int fd = large; fd >= 0; fd = fd == large ? held[0] : -1) {
        size_t total = 0, n;
        do {
            n = loop_drive_recv(fd, buf, sizeof buf);
            total += n;
        } while (n == sizeof buf);
        CHECK(total > 4 * 1024 * 1024 && n >= 2 && buf[n - 2] == ']' && buf[n - 1] == '\n');
    }
    for (unsigned i = 0; i < sizeof held / sizeof held[0]; i++)
        CHECK(!close(held[i]));
    CHECK(!close(large));
    last_target_changes(path, TARGETS_REMOVE);
    last_target_changes(path, TARGETS_RENAME);
    localapi_close();
    scratch_remove(dir);
}
