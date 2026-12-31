/* Exercise connection quotas and eviction through the public Unix socket. */
#define _GNU_SOURCE
#include "../prefs/routes_fixture.h"
#include "../support/clock.h"
#include "../support/scratch.h"
#include "base/feature.h"
#include "base/loop.h"
#include "ipn/ipn.h"
#include "localapi/localapi.h"
#include "localapi_client.h"
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static char path[96];
static const char status_request[] = "GET /localapi/v0/status HTTP/1.1\r\n\r\n";

/* One request on fd: a watch, or a missing route answered 404. Each request is a
 * millisecond after the last, so activity times give the idle order. */
static void request(int fd, int watch)
{
    char buf[1024];
    const char *req = watch ? "GET /localapi/v0/watch-ipn-bus HTTP/1.1\r\n\r\n"
                            : "GET /localapi/v0/missing HTTP/1.1\r\n\r\n";
    size_t received = localapi_test_until(fd, req, "\r\n\r\n", buf, sizeof buf);
    CHECK(strstr(buf, watch ? "200 OK" : "404 Not Found"));
    if (!watch) {
        const char expected[] = "404 page not found\n";
        char *body = strstr(buf, "\r\n\r\n") + 4;
        size_t offset = (size_t)(body - buf);
        CHECK(offset + sizeof expected - 1 <= sizeof buf);
        size_t length = received - offset;
        if (length < sizeof expected - 1)
            length += loop_drive_recv(fd, body + length, sizeof expected - 1 - length);
        CHECK(length == sizeof expected - 1 && !memcmp(body, expected, length));
    }
    test_clock_skip(1);
}
/* Sends req as root on a fresh connection; the response must contain want. */
static void expect(const char *req, const char *want)
{
    char buf[4096];
    int fd = localapi_test_dial(path, 0);
    localapi_test_until(fd, req, want, buf, sizeof buf);
    close(fd);
}
/* The server has closed fd. */
static void closed(int fd)
{
    char b;
    ssize_t n;
    for (unsigned pass = 0; pass < 100; pass++) {
        n = recv(fd, &b, 1, MSG_DONTWAIT);
        if (n >= 0 || errno != EAGAIN)
            break;
        loop_drive(1);
    }
    CHECK(n == 0 || (n < 0 && errno == ECONNRESET));
    close(fd);
}
/* Closes the connections, and lets the server release them. */
static void close_all(int *fds, unsigned n)
{
    for (unsigned i = 0; i < n; i++)
        close(fds[i]);
    loop_drive(1);
}

/* A uid evicts its own excess; streaming watches and the most recently active idle
 * connection survive table pressure, and the oldest non-streaming one goes. */
static void eviction(void)
{
    int root[5], other[5];
    for (int i = 1; i < 5; i++) {
        root[i] = localapi_test_dial(path, 0);
        request(root[i], 0);
    }
    for (int i = 0; i < 5; i++) {
        other[i] = localapi_test_dial(path, 65534);
        request(other[i], 0);
    }
    closed(other[0]);
    for (int i = 1; i < 5; i++)
        request(root[i], 0); /* A uid evicts its own excess. */
    request(root[1], 1);     /* Streaming watches survive table pressure. */
    request(root[2], 0);     /* Most recently active idle connection survives too. */
    int newcomer = localapi_test_dial(path, 65533);
    request(newcomer, 0);
    closed(other[1]); /* Oldest non-streaming connection in the full table. */
    request(root[2], 0);
    char b;
    CHECK(recv(root[1], &b, 1, MSG_DONTWAIT) < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
    close(newcomer);
    close_all(root + 1, 4);
    close_all(other + 2, 3);
}
/* Watchers of two uids fill the table; root's request still gets served. */
static void root_reserved_slot(void)
{
    int watchers[8];
    for (int i = 0; i < 8; i++) {
        watchers[i] = localapi_test_dial(path, i < 4 ? 65533 : 65534);
        if (i < 7) {
            request(watchers[i], 1);
            continue;
        }
        const char req[] = "GET /localapi/v0/watch-ipn-bus HTTP/1.1\r\n\r\n";
        ssize_t n = send(watchers[i], req, sizeof req - 1, MSG_NOSIGNAL);
        CHECK(n == sizeof req - 1 || (n < 0 && (errno == EPIPE || errno == ECONNRESET)));
        loop_drive(1); /* The eighth watcher may be refused to reserve root's slot. */
    }
    expect(status_request, "200 OK");
    close_all(watchers, 8);
}
/* Root's own watcher holds the reserved slot and three non-root uids fill the rest:
 * root's next request still gets served (it displaces a non-root watcher). */
static void root_displaces_watcher(void)
{
    static const uid_t uids[8] = {0, 65532, 65532, 65533, 65533, 65534, 65534, 65534};
    int watchers[8];
    for (int i = 0; i < 8; i++) {
        watchers[i] = localapi_test_dial(path, uids[i]);
        request(watchers[i], 1);
    }
    expect(status_request, "200 OK");
    close_all(watchers, 8);
}
/* Root is not held to the per-uid quota: four busy root watchers leave it a free slot. */
static void root_not_held_to_quota(void)
{
    int watchers[4];
    for (int i = 0; i < 4; i++) {
        watchers[i] = localapi_test_dial(path, 0);
        request(watchers[i], 1);
    }
    expect("GET /localapi/v0/missing HTTP/1.1\r\n\r\n", "404 Not Found");
    close_all(watchers, 4);
}
static void query_decoding(void)
{
    /* A query value is decoded whole: an escaped mask longer than its decoded
     * value still asks for the initial state. */
    expect("GET /localapi/v0/watch-ipn-bus?mask=%30%30%30%30%30%30%30%30%30%32 HTTP/1.1\r\n\r\n",
           "\"State\":");
    char long_query[17100];
    fmt(long_query, sizeof long_query, "GET /localapi/v0/status?peers=%017000d HTTP/1.1\r\n\r\n",
        0);
    expect(long_query, "200 OK"); /* Long targets borrow the bounded request body storage. */
    if (!UTS_HAS_DEBUG)
        return;
    expect("POST /localapi/v0/debug?action=rotate-disco-key%00junk HTTP/1.1\r\n\r\n",
           "400 Bad Request");
    expect("POST /localapi/v0/debug?action=rebind%ZZ HTTP/1.1\r\n\r\n", "400 Bad Request");
}

/* A form body counts when its media type is application/x-www-form-urlencoded in any case,
 * with or without parameters, as mime.ParseMediaType reads it; a longer type is no form. */
static void form_media_type(void)
{
    static const struct {
        const char *type, *want;
    } cases[] = {
        {"Application/X-WWW-Form-Urlencoded", "unknown action"},
        {"application/x-www-form-urlencoded; charset=utf-8", "unknown action"},
        {"application/x-www-form-urlencodedjunk", "missing parameter 'action'"},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        char req[256];
        fmt(req, sizeof req,
            "POST /localapi/v0/debug HTTP/1.1\r\nContent-Type: %s\r\nContent-Length: 12\r\n\r\n"
            "action=bogus",
            cases[i].type);
        expect(req, cases[i].want);
    }
}

/* A request's head does not reach the next request on the connection: a foreign HEAD with a
 * long query, a form body type and a reason is refused, and a plain GET after it gets its 404
 * with a body. */
static void request_fields_end_with_request(void)
{
    char first[600], buf[2048];
    fmt(first, sizeof first,
        "HEAD /localapi/v0/missing?pad=%0300d HTTP/1.1\r\nOrigin: http://x\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\nX-Tailscale-Reason: cmVhc29u\r\n\r\n",
        0);
    int fd = localapi_test_dial(path, 0);
    localapi_test_until(fd, first, "403 Forbidden", buf, sizeof buf);
    localapi_test_until(fd, "GET /localapi/v0/missing HTTP/1.1\r\n\r\n",
                        "\r\n\r\n404 page not found\n", buf, sizeof buf);
    CHECK(strstr(buf, "404 Not Found"));
    close(fd);
}

/* Dial headers the server refuses: an unknown network at once, a port too long for its field
 * once the host resolves. */
static void dial_header_errors(void)
{
    static const char head[] = "POST /localapi/v0/dial HTTP/1.1\r\nUpgrade: ts-dial\r\n"
                               "Connection: upgrade\r\nDial-Host: 127.0.0.1\r\n";
    char req[512];
    fmt(req, sizeof req, "%sDial-Port: 80\r\nDial-Network: sctp\r\n\r\n", head);
    expect(req, "resolve failure: unsupported network\n");
    fmt(req, sizeof req, "%sDial-Port: 000000080\r\n\r\n", head);
    expect(req, "resolve failure: invalid address\n");
}

/* The handlers that only check for one JSON object or null. */
static void json_object_bodies(void)
{
    static const struct {
        const char *path, *body, *want;
    } cases[] = {
        {"handle-push-message", " {\"a\":[1]} ", "204 No Content"},
        {"handle-push-message", "null", "204 No Content"},
        {"handle-push-message", "[1]", "unexpected EOF\n"},
        {"set-push-device-token", "\"x\"", "invalid JSON body\n"},
        {"set-push-device-token", "{", "invalid JSON body\n"},
        {"alpha-set-device-attrs", "{} 1", "unexpected EOF\n"},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        char req[256];
        fmt(req, sizeof req, "%s /localapi/v0/%s HTTP/1.1\r\nContent-Length: %zu\r\n\r\n%s",
            strcmp(cases[i].path, "alpha-set-device-attrs") ? "POST" : "PATCH", cases[i].path,
            strlen(cases[i].body), cases[i].body);
        expect(req, cases[i].want);
    }
}

static void large_request_contention(void)
{
    enum {
        PAD = 17000
    };
    char req[PAD + 128], reply[1024];
    size_t head = fmt(req, sizeof req,
                      "POST /localapi/v0/handle-push-message HTTP/1.1\r\n"
                      "Content-Length: %d\r\n\r\n",
                      PAD + 2);
    memset(req + head, ' ', PAD);
    memcpy(req + head + PAD, "{}", 3);
    int fd = localapi_test_dial(path, 0);
    size_t partial = head + PAD;
    CHECK(send(fd, req, partial, MSG_NOSIGNAL) == (ssize_t)partial);
    loop_drive(1);
    expect(req, "503 Service Unavailable");
    localapi_test_until(fd, "{}", "204 No Content", reply, sizeof reply);
    close(fd);
    expect(req, "204 No Content");
}

/* A large request's head, and the length of its body but the last two bytes. */
static size_t large_request(char *req, size_t cap, const char *head)
{
    enum {
        PAD = 17000
    };
    size_t n = fmt(req, cap, "%s HTTP/1.1\r\nContent-Length: %d\r\n\r\n", head, PAD + 2);
    CHECK(n + PAD + 3 <= cap);
    memset(req + n, ' ', PAD);
    memcpy(req + n + PAD, "{}", 3);
    return n + PAD;
}

/* A client without write permission that stalls a large body cannot keep it from root: one to
 * a route it may not use is never buffered and is refused once it ends, and root takes the
 * shared buffer from one to a route it may read. */
static void unprivileged_large_body_yields(void)
{
    char req[17128], stalled[17128], reply[1024];
    large_request(req, sizeof req, "POST /localapi/v0/handle-push-message");
    size_t partial =
        large_request(stalled, sizeof stalled, "POST /localapi/v0/handle-push-message");
    int nobody = localapi_test_dial(path, 65534);
    CHECK(send(nobody, stalled, partial, MSG_NOSIGNAL) == (ssize_t)partial);
    loop_drive(1);
    expect(req, "204 No Content");
    localapi_test_until(nobody, "{}", "403 Forbidden", reply, sizeof reply);
    close(nobody);

    partial = large_request(stalled, sizeof stalled, "GET /localapi/v0/status");
    nobody = localapi_test_dial(path, 65534);
    CHECK(send(nobody, stalled, partial, MSG_NOSIGNAL) == (ssize_t)partial);
    loop_drive(1);
    expect(req, "204 No Content");
    closed(nobody);
}

/* A full table never evicts a connection that may write for a newcomer that may not: root's
 * oldest connection outlives the newcomer, and the oldest of another uid goes instead. */
static void unprivileged_newcomer_spares_root(void)
{
    int root[2], other[6];
    for (int i = 0; i < 2; i++) {
        root[i] = localapi_test_dial(path, 0);
        request(root[i], 0);
    }
    for (int i = 0; i < 6; i++) {
        other[i] = localapi_test_dial(path, i < 4 ? 65534 : 65533);
        request(other[i], 0);
    }
    int newcomer = localapi_test_dial(path, 65532);
    request(newcomer, 0);
    closed(other[0]);
    request(root[1], 0);
    close(newcomer);
    close_all(root, 2);
    close_all(other + 1, 5);
}

static void dial_broadcast_error(void)
{
    /* Linux rejects this UDP connect without SO_BROADCAST. Go reports the
     * BareDial net.OpError, including its connect syscall error. */
    expect(
        "POST /localapi/v0/debug-dial-types?ip=255.255.255.255&port=1&network=udp "
        "HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
        "[BareDial] connected=false err=dial udp 255.255.255.255:1: connect: permission denied\n");
}

static void unknown_file_put_path_keeps_connection(void)
{
    int fd = localapi_test_dial(path, 0);
    char buf[1024];
    localapi_test_until(fd,
                        "PUT /localapi/v0/file-putX HTTP/1.1\r\n"
                        "Content-Length: 4\r\n\r\ndata",
                        "\r\n\r\n404 page not found\n", buf, sizeof buf);
    CHECK(strstr(buf, "404 Not Found"));
    request(fd, 0);
    close(fd);
}

static void patch_advertised_routes(unsigned count, const char *want)
{
    char body[IPN_ROUTES_JSON + 64], request[sizeof body + 128];
    size_t n = fmt(body, sizeof body, "{\"AdvertiseRoutesSet\":true,\"AdvertiseRoutes\":[");
    for (unsigned i = 0; i < count; i++)
        n += fmt(body + n, sizeof body - n, "%s\"10.%u.%u.0/24\"", i ? "," : "", i / 256, i % 256);
    n += fmt(body + n, sizeof body - n, "]}");
    CHECK(n < sizeof body);
    CHECK(fmt(request, sizeof request,
              "PATCH /localapi/v0/prefs HTTP/1.1\r\n"
              "Content-Length: %u\r\n\r\n%s",
              (unsigned)n, body) < sizeof request);
    expect(request, want);
}

static void advertised_route_count_limit(void)
{
    CHECK(!ipn_init("mem:", -1, NULL));
    patch_advertised_routes(IPN_MAX_ROUTES, "200 OK");
    char saved[IPN_ROUTES_JSON + 1];
    fmt_copy(saved, sizeof saved, routes_fixture_get(ipn_current_prefs()));
    struct netprefix prefix;
    size_t cursor = 0, count = 0;
    while (ipn_prefs_next_route(ipn_current_prefs(), &cursor, &prefix))
        count++;
    CHECK(count == IPN_MAX_ROUTES);
    static char reply[IPN_PREFS_INDENTED + 1024];
    int fd = localapi_test_dial(path, 0);
    localapi_test_until(fd, "GET /localapi/v0/prefs HTTP/1.1\r\n\r\n", "\n}\n", reply,
                        sizeof reply);
    CHECK(strstr(reply, "200 OK"));
    char last[32];
    fmt(last, sizeof last, "\"10.%u.%u.0/24\"", (IPN_MAX_ROUTES - 1) / 256,
        (IPN_MAX_ROUTES - 1) % 256);
    CHECK(strstr(reply, last));
    close(fd);

    patch_advertised_routes(IPN_MAX_ROUTES + 1, "400 Bad Request");
    CHECK_STR(saved, routes_fixture_get(ipn_current_prefs()));
}

int main(void)
{
    CHECK(geteuid() == 0);
    char dir[64];
    scratch_dir(dir, sizeof dir, "localapi");
    CHECK(!chmod(dir, 0755)); /* other uids connect too */
    fmt(path, sizeof path, "%s/api", dir);
    CHECK(loop_init() == 0 && localapi_listen(path) == 0);
    eviction();
    root_reserved_slot();
    root_displaces_watcher();
    root_not_held_to_quota();
    unprivileged_newcomer_spares_root();
    query_decoding();
    request_fields_end_with_request();
    if (UTS_HAS_SSH) /* the outbound proxy also serves dial; SSH is enough to test it */
        dial_header_errors();
    /* These drive handlers only the debug feature serves. */
    if (UTS_HAS_DEBUG) {
        form_media_type();
        json_object_bodies();
        large_request_contention();
        unprivileged_large_body_yields();
        dial_broadcast_error();
    }
    unknown_file_put_path_keeps_connection();
    advertised_route_count_limit();
    scratch_remove(dir);
    return 0;
}
