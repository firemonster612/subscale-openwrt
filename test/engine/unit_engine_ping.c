/* Ping request slots and the PeerAPI HTTP deadline. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/clock.h"
#include "../support/listener.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/sock.h"
#include "engine/engine.h"
#include "engine/engine_ping_peerapi.h"
#include "engine_fixture.h"
#include "proto/http1.h"
#include <stdbool.h>
#include <string.h>
#include <unistd.h>

static unsigned calls[9];
static struct netmap nm;
static void done(void *ctx, const struct engine_ping_result *r)
{
    unsigned i = (unsigned)((unsigned *)ctx - calls);
    CHECK(i == 8 && !strcmp(r->ip, "100.64.0.2") && !strcmp(r->err, "too many pings in flight"));
    calls[i]++;
}

static char status_error[128];
static bool status_done;

static void record_status(struct engine_peerapi_probe *probe, const char *error)
{
    (void)probe;
    fmt_copy(status_error, sizeof status_error, error ? error : "");
    status_done = true;
}

static void status_line_policies(void)
{
    static const struct {
        const char *packet, *error;
        int http;
    } cases[] = {
        {"HTTP/1.1 200 OK\r\n\r\n", "", HTTP1_DONE},
        {"HTTP/1.0 404 Missing\r\n\r\n", "HTTP status 404 Missing", HTTP1_DONE},
        {"HTTP/1.2 200 OK\r\n\r\n", "", HTTP1_ERROR},
        {"HTTP/1.1 9 Missing\r\n\r\n", "HTTP status 9 Missing", HTTP1_ERROR},
    };
    struct netaddr target = listener_loopback(AF_INET);
    int server = listener_open(&target, SOCK_CLOEXEC);
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        struct http1 http;
        http1_init(&http, NULL, NULL, NULL);
        http.no_body = 1;
        size_t used, n = strlen(cases[i].packet);
        CHECK(http1_feed(&http, (const uint8_t *)cases[i].packet, n, &used) == cases[i].http);

        struct engine_peerapi_probe probe;
        status_done = false;
        engine_peerapi_probe(&probe, &target, record_status);
        int client = accept4(server, NULL, NULL, SOCK_CLOEXEC);
        CHECK(client >= 0);
        char method[6];
        CHECK(loop_drive_recv(client, method, sizeof method) == sizeof method);
        CHECK(!memcmp(method, "HEAD /", sizeof method) && !status_done);
        CHECK(write(client, cases[i].packet, n) == (ssize_t)n);
        loop_drive(1);
        CHECK(status_done && !strcmp(status_error, cases[i].error));
        close(client);
    }
    close(server);
}

static void timeout_done(void *ctx, const struct engine_ping_result *r)
{
    unsigned *completed = ctx;
    CHECK(!strcmp(r->ip, "127.0.0.1") && !strcmp(r->node_ip, r->ip));
    CHECK_STR(r->err, "context deadline exceeded");
    CHECK(r->latency_us >= 10000000 && !r->peerapi_url[0]);
    (*completed)++;
}

static void peerapi_timeout(void)
{
    struct netaddr bound = listener_loopback(AF_INET);
    int server = listener_open(&bound, SOCK_CLOEXEC);
    char json[256];
    size_t n = fmt(json, sizeof json,
                   "{\"Peers\":[{\"ID\":2,\"Addresses\":[\"127.0.0.1/32\"],"
                   "\"Hostinfo\":{\"Services\":[{\"Proto\":\"peerapi4\",\"Port\":%u}]}}]}",
                   bound.port);
    netmap_apply(&nm, json, n);
    struct netaddr peer;
    unsigned completed = 0;
    CHECK(!netaddr_parse(&peer, "127.0.0.1"));
    engine_ping(&nm, &peer, ENGINE_PING_PEERAPI, 0, timeout_done, &completed);
    int client = accept4(server, NULL, NULL, SOCK_CLOEXEC);
    CHECK(client >= 0);
    char method[6];
    CHECK(loop_drive_recv(client, method, sizeof method) == sizeof method);
    CHECK(!memcmp(method, "HEAD /", sizeof method) && !completed);
    test_clock_skip(10000);
    loop_drive(1);
    CHECK(completed == 1);
    close(client);
    close(server);
}

int main(void)
{
    static uint8_t arena[16384];
    static const char map[] = "{\"Node\":{\"ID\":1,\"Addresses\":[\"100.64.0.1/32\"]},"
                              "\"Peers\":[{\"ID\":2,\"Addresses\":[\"100.64.0.2/32\"]}]}";
    engine_fixture_init(NULL);
    netmap_fixture(&nm, arena, sizeof arena, map, sizeof map - 1);
    struct netaddr peer;
    CHECK(!netaddr_parse(&peer, "100.64.0.2"));
    for (unsigned i = 0; i < 9; i++)
        engine_ping(&nm, &peer, ENGINE_PING_ICMP, 0, done, &calls[i]);
    CHECK(calls[8] == 1);
    engine_ping_cancel(NULL);
    if (UTS_HAS_PEERAPICLIENT) {
        peerapi_timeout();
        status_line_policies();
    }
    engine_close();
    return 0;
}
