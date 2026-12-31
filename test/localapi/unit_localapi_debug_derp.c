/* debug-derp-region runs against a fake DERP region: probes and relays answered by the test,
 * so a run's report holds only what that run saw. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/check.h"
#include "../support/scratch.h"
#include "../support/wrap.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "derp/derp_probe.h"
#include "derp/derpconn.h"
#include "ipn/ipn.h"
#include "localapi/localapi.h"
#include "localapi_client.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static struct netmap nm;
static uint8_t arena[16384];
static const struct node_public server_key = {{9}};

/* What the fake relay does when the job starts it: connect at once, or wait for the test. */
static int relay_connects;
static struct derpconn_cb relay_cb;
static void *relay_ctx;
/* The waiting relay's failure arrives on this pipe, as a real one arrives on its socket. */
static int relay_pipe[2];
static struct loop_fd relay_fd = {.fd = -1};

const struct netmap *__wrap_ipn_netmap(void)
{
    return &nm;
}
WRAP_STUB(ipn_netmap);
int __wrap_derp_probe(const struct derp_node *node, enum derp_probe_kind kind, uint16_t stun_port,
                      derp_probe_cb *done, void *ctx)
{
    (void)node;
    (void)kind;
    (void)stun_port;
    const struct derp_probe_result ok = {.connected = 1};
    done(ctx, &ok);
    return 0;
}
WRAP_STUB(derp_probe);
void __wrap_derp_probe_cancel(void *ctx)
{
    (void)ctx;
}
WRAP_STUB(derp_probe_cancel);
static void relay_failed(struct loop_fd *f, uint32_t events)
{
    (void)events;
    char b;
    CHECK(read(f->fd, &b, 1) == 1);
    loop_del(f);
    relay_cb.state(relay_ctx, 0, derpconn_error_system(ECONNREFUSED));
}
int __wrap_derpconn_start(struct derpconn *c, const struct derp_node *node,
                          const struct node_private *key, const struct derpconn_cb *cb, void *ctx)
{
    (void)c;
    (void)node;
    (void)key;
    relay_cb = *cb;
    relay_ctx = ctx;
    if (relay_connects)
        cb->state(ctx, 1, derpconn_error_none());
    else {
        relay_fd = (struct loop_fd){.fd = relay_pipe[0], .events = EPOLLIN, .cb = relay_failed};
        CHECK(!loop_add(&relay_fd));
    }
    return 0;
}
WRAP_STUB(derpconn_start);
void __wrap_derpconn_close(struct derpconn *c)
{
    (void)c;
}
WRAP_STUB(derpconn_close);
int __wrap_derpconn_busy(const struct derpconn *c)
{
    (void)c;
    return 0;
}
WRAP_STUB(derpconn_busy);
const struct node_public *__wrap_derpconn_server_key(const struct derpconn *c)
{
    (void)c;
    return &server_key;
}
WRAP_STUB(derpconn_server_key);

static const char request[] = "POST /localapi/v0/debug-derp-region?region=1 HTTP/1.1\r\n"
                              "Content-Length: 0\r\n\r\n";

static int relay_waiting(void)
{
    return relay_ctx != NULL;
}

/* A run whose relay fails as its client leaves, in one loop turn, leaves nothing to the next
 * run: its report has no DERP error. */
static void run_after_cancelled_run(const char *path)
{
    int fd = localapi_test_dial(path, 0);
    CHECK(send(fd, request, sizeof request - 1, MSG_NOSIGNAL) == sizeof request - 1);
    loop_drive_until(relay_waiting, 2000);
    CHECK(write(relay_pipe[1], "x", 1) == 1);
    close(fd);
    loop_drive(1);

    relay_connects = 1;
    char reply[8192];
    fd = localapi_test_dial(path, 0);
    localapi_test_until(fd, request, "\"Errors\":", reply, sizeof reply);
    loop_drive(10);
    size_t n = strlen(reply);
    ssize_t got = recv(fd, reply + n, sizeof reply - 1 - n, MSG_DONTWAIT);
    reply[n + (got > 0 ? (size_t)got : 0)] = 0;
    close(fd);
    CHECK(strstr(reply, "200 OK"));
    CHECK(strstr(reply, "\"Errors\":null"));
    CHECK(!strstr(reply, "@ try"));
}

int main(void)
{
    CHECK(geteuid() == 0);
    static const char map[] =
        "{\"Node\":{\"ID\":1},\"DERPMap\":{\"Regions\":{\"1\":{\"RegionID\":1,"
        "\"RegionCode\":\"r1\",\"Nodes\":[{\"Name\":\"1a\",\"RegionID\":1,"
        "\"HostName\":\"derp.test\",\"IPv4\":\"127.0.0.1\"}]}}}}";
    netmap_fixture(&nm, arena, sizeof arena, map, sizeof map - 1);
    CHECK(!pipe2(relay_pipe, O_CLOEXEC | O_NONBLOCK));
    char dir[64], path[96];
    scratch_dir(dir, sizeof dir, "localapi-debug-derp");
    fmt(path, sizeof path, "%s/api", dir);
    CHECK(loop_init() == 0 && localapi_listen(path) == 0);
    run_after_cancelled_run(path);
    scratch_remove(dir);
    return 0;
}
