/* Drive PeerAPI over real sockets with a controllable loopback child. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/clock.h"
#include "../support/listener.h"
#include "../support/wrap.h"
#include "drive/drive_supervisor.h"
#include "peerapi/peerapi_internal.h"
#include "peerapi_tun.h"
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static struct netaddr server;
static struct conn_listener accessor;
static int backend;
static char endpoint[48];
static const char request_line[] = "GET /v0/drive/docs/file HTTP/1.1\r\n";
static const char request_headers[] = "Host: peer\r\n\r\n";

const char *__wrap_drive_supervisor_endpoint(const char *name)
{
    return !strcmp(name, "docs") ? endpoint : NULL;
}
WRAP_STUB(drive_supervisor_endpoint);

static void send_text(int fd, const char *s)
{
    CHECK_INT(send(fd, s, strlen(s), MSG_NOSIGNAL), strlen(s));
}

static int open_peer(const char *source)
{
    int front = peerapi_test_dial(source, &server);
    send_text(front, request_line);
    return front;
}

static int start_proxy(const char *source, int *child)
{
    int front = open_peer(source);
    send_text(front, request_headers);
    loop_drive(1);
    *child = accept4(backend, NULL, NULL, SOCK_NONBLOCK);
    CHECK(*child >= 0);
    char head[512];
    loop_drive(1);
    ssize_t n = recv(*child, head, sizeof head - 1, MSG_DONTWAIT);
    CHECK(n > 0);
    head[n] = 0;
    CHECK(strstr(head, "GET /token/docs/file HTTP/1.1\r\nHost: ") == head);
    CHECK(strstr(head, "\r\n\r\n"));
    return front;
}

static void read_reply(int front, char *reply, size_t cap)
{
    reply[loop_drive_recv(front, reply, cap - 1)] = 0;
    char extra;
    CHECK_INT(recv(front, &extra, 1, MSG_DONTWAIT), 0);
    CHECK(!close(front));
}

static void expect_bad_gateway(int front)
{
    char reply[512];
    read_reply(front, reply, sizeof reply);
    CHECK(strstr(reply, "HTTP/1.1 502 Bad Gateway\r\n") == reply);
    CHECK(!strstr(reply, "X-Content-Type-Options"));
    const char *body = strstr(reply, "\r\n\r\n");
    CHECK(body && !body[4]);
}

static void expect_busy(const char *source)
{
    int front = open_peer(source);
    send_text(front, request_headers);
    expect_bad_gateway(front);
}

static int open_accessor(const char *request)
{
    int front = peerapi_test_dial("127.0.0.1", &accessor.addr);
    send_text(front, request);
    return front;
}

static void discover(void)
{
    int front = open_accessor("PROPFIND / HTTP/1.1\r\nHost: local\r\nDepth: 0\r\n\r\n");
    char reply[2048];
    read_reply(front, reply, sizeof reply);
    CHECK(strstr(reply, "HTTP/1.1 207 Multi-Status\r\n") == reply);
}

static void slot_limits(void)
{
    int stalled[PEERAPI_PEER_CONNECTIONS];
    for (unsigned i = 0; i < PEERAPI_PEER_CONNECTIONS; i++)
        stalled[i] = open_peer("127.0.0.5");
    loop_drive(1);

    int child[3];
    int front[3];
    front[0] = start_proxy("127.0.0.2", &child[0]);
    for (unsigned i = 0; i < PEERAPI_PEER_CONNECTIONS; i++)
        CHECK(!close(stalled[i]));
    loop_drive(1);

    front[1] = start_proxy("127.0.0.2", &child[1]);
    expect_busy("127.0.0.2");
    front[2] = start_proxy("127.0.0.3", &child[2]);
    expect_busy("127.0.0.3");
    expect_busy("127.0.0.4");
    discover();

    for (unsigned i = 0; i < 3; i++)
        CHECK(!close(front[i]));
    loop_drive(1);
    for (unsigned i = 0; i < 3; i++)
        CHECK(!close(child[i]));
}

static void child_failures(void)
{
    int child;
    int front = start_proxy("127.0.0.2", &child);
    loop_drive(PEERAPI_IDLE_MS + 1);
    char byte;
    CHECK(recv(front, &byte, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
    CHECK(!close(child));
    expect_bad_gateway(front);

    front = start_proxy("127.0.0.2", &child);
    send_text(child, "HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nshort");
    loop_drive(1);
    CHECK(!close(child));
    char reply[512];
    read_reply(front, reply, sizeof reply);
    CHECK(strstr(reply, "HTTP/1.1 200 OK\r\n") == reply);
    const char *body = strstr(reply, "\r\n\r\n");
    CHECK(body);
    CHECK_STR(body + 4, "short");
}

/* A peer trickling a chunked body restarts the idle timer with every byte; once the body falls
 * below DRIVE_PROXY_MIN_RATE after the grace, the proxy closes and frees the slot. */
static void slow_upload(void)
{
    int front = peerapi_test_dial("127.0.0.2", &server);
    send_text(front,
              "PUT /v0/drive/docs/file HTTP/1.1\r\nHost: peer\r\n"
              "Transfer-Encoding: chunked\r\n\r\n");
    loop_drive(1);
    int child = accept4(backend, NULL, NULL, SOCK_NONBLOCK);
    CHECK(child >= 0);
    /* The first byte lands inside the grace; the second, 18 s in, is far below the rate. */
    char byte;
    for (unsigned i = 0; i < 2; i++) {
        CHECK(recv(front, &byte, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
        loop_drive(PEERAPI_IDLE_MS - 1000);
        send_text(front, "1\r\nx\r\n");
        loop_drive(1);
    }
    CHECK_INT(recv(front, &byte, 1, MSG_DONTWAIT), 0);
    CHECK(!close(front));
    CHECK(!close(child));
    int next;
    front = start_proxy("127.0.0.2", &next);
    CHECK(!close(front));
    loop_drive(1);
    CHECK(!close(next));
}

/* The accessor acts as this node, so a source that is neither self nor loopback is refused. */
static void foreign_accessor(void)
{
    struct netaddr outside;
    CHECK(!netaddr_parse(&outside, "100.64.0.9"));
    CHECK(peerapi_drive_accept(&accessor, &outside) == CONN_REFUSE);
}

static void accessor_limits(int listener_a, int listener_b)
{
    const char *a = "GET /a/docs/file HTTP/1.1\r\nHost: local\r\n\r\n";
    const char *b = "GET /b/docs/file HTTP/1.1\r\nHost: local\r\n\r\n";
    int first = open_accessor(a);
    loop_drive(1);
    int child_a = accept4(listener_a, NULL, NULL, SOCK_NONBLOCK);
    CHECK(child_a >= 0);
    expect_bad_gateway(open_accessor(a));
    int second = open_accessor(b);
    loop_drive(1);
    int child_b = accept4(listener_b, NULL, NULL, SOCK_NONBLOCK);
    CHECK(child_b >= 0);
    discover();
    CHECK(!close(first));
    CHECK(!close(second));
    CHECK(!close(child_a));
    CHECK(!close(child_b));
    loop_drive(1);
}

static void virtual_copy_move(void)
{
    static const struct {
        const char *method, *headers, *status;
    } cases[] = {
        {"COPY", "", "400 Bad Request"},
        {"COPY", "Destination: http://local/%xx\r\n", "400 Bad Request"},
        {"COPY", "Destination: http://local/a\r\nOverwrite: F\r\n", "412 Precondition Failed"},
        {"MOVE", "Destination: /a\r\n", "412 Precondition Failed"},
        {"MOVE", "Destination: /a\r\nOverwrite: T\r\n", "403 Forbidden"},
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        char request[192], reply[256], prefix[64];
        fmt(request, sizeof request, "%s / HTTP/1.1\r\nHost: local\r\n%s\r\n", cases[i].method,
            cases[i].headers);
        fmt(prefix, sizeof prefix, "HTTP/1.1 %s\r\n", cases[i].status);
        read_reply(open_accessor(request), reply, sizeof reply);
        CHECK(strstr(reply, prefix) == reply);
    }
}

static void large_discovery(const struct ipn_prefs *prefs)
{
    enum {
        PEERS = 32
    };
    static struct netmap map;
    static uint8_t arena[65536];
    static char json[16384], reply[32768];
    static const char label[] = "long-long-long-long-long-long-long-long-long-long-long-long-long-"
                                "long-long-long-long-long-long-long-long-long-long-long-long-long-";
    size_t used = fmt(json, sizeof json,
                      "{\"Node\":{\"ID\":1,\"Addresses\":[\"127.0.0.1/32\"],"
                      "\"CapMap\":{\"drive:access\":[]}},\"Domain\":\"example.net\",\"Peers\":[");
    for (unsigned i = PEERS; i; i--)
        used += fmt(json + used, sizeof json - used,
                    "%s{\"ID\":%u,\"Name\":\"%02u%s\",\"Online\":true,"
                    "\"Addresses\":[\"127.0.0.%u/32\"],\"Hostinfo\":{\"Services\":["
                    "{\"Proto\":\"peerapi4\",\"Port\":9000}]}}",
                    i == PEERS ? "" : ",", i + 1, i, label, i + 1);
    used += fmt(
        json + used, sizeof json - used,
        "],\"PacketFilter\":[{\"SrcIPs\":[\"127.0.0.0/8\"],\"CapGrant\":[{"
        "\"Dsts\":[\"127.0.0.1/32\"],\"CapMap\":{\"tailscale.com/cap/drive-sharer\":null}}]}]}");
    CHECK(used < sizeof json);
    netmap_fixture(&map, arena, sizeof arena, json, used);
    CHECK(!peerapi_reconfig(&map, prefs));
    const char request[] = "PROPFIND /example.net HTTP/1.1\r\nHost: local\r\nDepth: 1\r\n\r\n";
    read_reply(open_accessor(request), reply, sizeof reply);
    CHECK(strstr(reply, "HTTP/1.1 207 Multi-Status\r\n") == reply);
    const char *at = reply;
    for (unsigned i = 1; i <= PEERS; i++) {
        char href[200];
        fmt(href, sizeof href, "<D:href>/example.net/%02u%s/</D:href>", i, label);
        at = strstr(at, href);
        CHECK(at);
    }
    /* A path deep enough to reach a peer is routed by its second segment, whatever the first
     * says (the peer's PeerAPI port is closed, so routing shows as 502); the root is not. */
    char foreign[300];
    fmt(foreign, sizeof foreign,
        "GET /other.example/01%s/docs/file HTTP/1.1\r\nHost: local\r\n\r\n", label);
    expect_bad_gateway(open_accessor(foreign));
    read_reply(open_accessor("PROPFIND /other.example HTTP/1.1\r\nHost: local\r\nDepth: 0\r\n\r\n"),
               reply, sizeof reply);
    CHECK(strstr(reply, "HTTP/1.1 404 ") == reply);
}

static void cache_listing(int listener, const char *path)
{
    static const char body[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><D:multistatus xmlns:D=\"DAV:\">"
        "<D:response><D:href>/docs/</D:href></D:response>"
        "<D:response><D:href>/docs/file</D:href>"
        "<D:propstat><D:prop><D:getcontentlength>12</D:getcontentlength></D:prop>"
        "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>";
    char request[160], response[512], reply[1024];
    fmt(request, sizeof request, "PROPFIND %s HTTP/1.1\r\nHost: local\r\nDepth: 1\r\n\r\n", path);
    int front = open_accessor(request);
    loop_drive(1);
    int child = accept4(listener, NULL, NULL, SOCK_NONBLOCK);
    CHECK(child >= 0);
    fmt(response, sizeof response,
        "HTTP/1.1 207 Multi-Status\r\nContent-Type: text/xml; charset=utf-8\r\n"
        "Content-Length: %zu\r\n\r\n%s",
        sizeof body - 1, body);
    send_text(child, response);
    read_reply(front, reply, sizeof reply);
    CHECK(strstr(reply, "HTTP/1.1 207 Multi-Status\r\n") == reply);
    CHECK(!close(child));
}

static void metadata_cache(int listener_a, int listener_b)
{
    cache_listing(listener_a, "/a/docs");
    test_clock_skip(8000);
    cache_listing(listener_b, "/b/docs");
    CHECK(!close(listener_a));
    CHECK(!close(listener_b));
    test_clock_skip(3000);
    const char a[] = "PROPFIND /a/docs/file HTTP/1.1\r\nHost: local\r\nDepth: 0\r\n\r\n";
    const char b[] = "PROPFIND /b/docs/file HTTP/1.1\r\nHost: local\r\nDepth: 0\r\n\r\n";
    char reply[1024];
    expect_bad_gateway(open_accessor(a));
    read_reply(open_accessor(b), reply, sizeof reply);
    CHECK(strstr(reply, "HTTP/1.1 207 Multi-Status\r\n") == reply);
    CHECK(strstr(reply, "<D:href>/b/docs/file</D:href>"));
    const char self[] = "PROPFIND /b/docs HTTP/1.1\r\nHost: local\r\nDepth: 0\r\n\r\n";
    read_reply(open_accessor(self), reply, sizeof reply);
    CHECK(strstr(reply, "<D:href>/b/docs/</D:href>"));
    CHECK(!strstr(reply, "<D:href>/b/docs/file</D:href>"));
    expect_bad_gateway(open_accessor("PUT /b/docs/new HTTP/1.1\r\nHost: local\r\n\r\n"));
    expect_bad_gateway(open_accessor(b));
}

int main(void)
{
    static struct netmap map;
    static struct ipn_prefs prefs;
    static uint8_t arena[8192];
    static const char map_format[] =
        "{\"Node\":{\"ID\":1,\"User\":1,\"Addresses\":[\"127.0.0.1/32\"],"
        "\"CapMap\":{\"drive:share\":[],\"drive:access\":[]}},\"Peers\":["
        "{\"ID\":2,\"User\":2,\"Name\":\"a\",\"Addresses\":[\"127.0.0.2/32\"],"
        "\"Key\":\"nodekey:0200000000000000000000000000000000000000000000000000000000000000\","
        "\"Hostinfo\":{\"Services\":[{\"Proto\":\"peerapi4\",\"Port\":%u}]}},"
        "{\"ID\":3,\"User\":3,\"Name\":\"b\",\"Addresses\":[\"127.0.0.3/32\"],"
        "\"Key\":\"nodekey:0300000000000000000000000000000000000000000000000000000000000000\","
        "\"Hostinfo\":{\"Services\":[{\"Proto\":\"peerapi4\",\"Port\":%u}]}},"
        "{\"ID\":4,\"User\":4,\"Addresses\":[\"127.0.0.4/32\"]},"
        "{\"ID\":5,\"User\":5,\"Addresses\":[\"127.0.0.5/32\"]}],"
        "\"PacketFilter\":[{\"SrcIPs\":[\"127.0.0.2\",\"127.0.0.3\",\"127.0.0.4\"],"
        "\"CapGrant\":[{\"Dsts\":[\"127.0.0.1/32\"],\"CapMap\":{"
        "\"tailscale.com/cap/drive\":[{\"shares\":[\"docs\"],\"access\":\"rw\"}]}}]}]}";
    CHECK(!loop_init());
    peerapi_tun_init();
    struct netaddr addr_a, addr_b;
    CHECK(!netaddr_parse(&addr_a, "127.0.0.2"));
    CHECK(!netaddr_parse(&addr_b, "127.0.0.3"));
    int upstream_a = listener_open(&addr_a, SOCK_NONBLOCK);
    int upstream_b = listener_open(&addr_b, SOCK_NONBLOCK);
    char json[sizeof map_format + 8];
    size_t json_len = fmt(json, sizeof json, map_format, addr_a.port, addr_b.port);
    netmap_fixture(&map, arena, sizeof arena, json, json_len);
    CHECK(peerapi_reconfig(&map, &prefs));
    server = listener_loopback(AF_INET);
    server.port = peerapi_port(&server);
    struct netaddr address = listener_loopback(AF_INET);
    backend = listener_open(&address, SOCK_NONBLOCK);
    fmt(endpoint, sizeof endpoint, "token|127.0.0.1:%u", address.port);
    accessor = (struct conn_listener){
        .addr = listener_loopback(AF_INET),
        .mode = CONN_LISTEN_HOST,
        .accept = peerapi_drive_accept,
    };
    CHECK(!conn_listen(&accessor));
    slot_limits();
    slow_upload();
    foreign_accessor();
    accessor_limits(upstream_a, upstream_b);
    virtual_copy_move();
    child_failures();
    metadata_cache(upstream_a, upstream_b);
    large_discovery(&prefs);
    conn_unlisten(&accessor);
    CHECK(!close(backend));
    CHECK(peerapi_reconfig(NULL, NULL));
    return 0;
}
