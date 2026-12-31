/* Serve's HTTP exchange and reverse proxy as a client and a proxied backend see them: uploads,
 * deadlines, Expect: 100-continue, HTTP/1.0 clients, absolute-form targets and upgrades. */
#define _GNU_SOURCE
#include "../support/clock.h"
#include "../support/scratch.h"
#include "base/stream.h"
#include "serve/serve_http_internal.h"
#include "serve_proxy_fixture.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* Everything left on fd before its peer closed. A peer that closes with bytes of ours unread
 * resets the socket once its own bytes are read. */
static void read_to_close(int fd, char *out, size_t cap)
{
    size_t used = 0;
    for (;;) {
        ssize_t n = read(fd, out + used, cap - used - 1);
        if (n <= 0) {
            CHECK(!n || errno == ECONNRESET);
            break;
        }
        used += (size_t)n;
        CHECK(used + 1 < cap);
    }
    out[used] = 0;
}
static void skip_to(uint64_t when)
{
    CHECK(loop_now() <= when);
    test_clock_skip(when - loop_now());
}
static void open_path(const char *path)
{
    char json[1200];
    fmt(json, sizeof json,
        "{\"Web\":{\"node1.tail.test:8080\":{\"Handlers\":{"
        "\"/\":{\"Path\":\"%s\"}}}}}",
        path);
    serve_proxy_test_open_exchange(json, SERVE_PROXY_TEST_NODE1, 0);
}
/* A scratch file of size bytes served at /. The caller unlinks path once a request has
 * opened it. */
static void open_file(char *path, size_t cap, off_t size)
{
    int fd = scratch_file(path, cap, "serve-slow-file");
    CHECK(fd >= 0 && !ftruncate(fd, size) && !close(fd));
    open_path(path);
}
/* A backend that answers garbage while the upload still flows gets the client a 502, and
 * the connection closes because the upload never finished. */
static void backend_fails_mid_upload(void)
{
    char head[1024], reply[1024], fill[4096] = {0};
    serve_proxy_test_start(
        "POST /api HTTP/1.1\r\nHost: node1\r\nContent-Length: 1000000000\r\n\r\n");
    serve_proxy_test_accept_backend(head, sizeof head);
    serve_proxy_test_send_text(serve_proxy_test_client, "ab");
    serve_proxy_test_pump();
    serve_proxy_test_read_text(serve_proxy_test_backend, head, sizeof head);
    CHECK_STR(head, "ab");
    /* The backend reads no more, so Serve's writes to it stall and then the client's do. */
    int small = 4096;
    CHECK(!setsockopt(serve_proxy_test_backend, SOL_SOCKET, SO_RCVBUF, &small, sizeof small));
    while (send(serve_proxy_test_client, fill, sizeof fill, MSG_DONTWAIT | MSG_NOSIGNAL) > 0)
        serve_proxy_test_pump();
    CHECK(errno == EAGAIN);
    serve_proxy_test_send_text(serve_proxy_test_backend, "invalid status\r\n\r\n");
    serve_proxy_test_pump();
    CHECK(serve_proxy_test_peer_closed(serve_proxy_test_client));
    read_to_close(serve_proxy_test_client, reply, sizeof reply);
    CHECK(strstr(reply, " 502 ") && strstr(reply, "\r\nConnection: close\r\n"));
    serve_proxy_test_finish();
}
/* The backend's response head is due SERVE_HEAD_MS after the request head reached it,
 * however much of the upload flows meanwhile. */
static void response_head_deadline(void)
{
    char head[1024];
    uint64_t sent = loop_now();
    serve_proxy_test_start("POST /api HTTP/1.1\r\nHost: node1\r\nContent-Length: 3\r\n\r\n");
    serve_proxy_test_accept_backend(head, sizeof head);
    serve_proxy_test_send_text(serve_proxy_test_backend, "HTTP/1.1 200 OK\r\nX-Slow: ");
    skip_to(sent + SERVE_HEAD_MS / 2);
    serve_proxy_test_send_text(serve_proxy_test_client, "a");
    serve_proxy_test_pump();
    serve_proxy_test_read_text(serve_proxy_test_backend, head, sizeof head);
    CHECK_STR(head, "a");
    skip_to(sent + SERVE_HEAD_MS - 1);
    loop_drive(0);
    CHECK(!serve_proxy_test_peer_closed(serve_proxy_test_client));
    test_clock_skip(1);
    loop_drive(0);
    CHECK(serve_proxy_test_peer_closed(serve_proxy_test_client) &&
          serve_proxy_test_peer_closed(serve_proxy_test_backend));
    serve_proxy_test_finish();
}
/* A download stays open past SERVE_IDLE_MS while each write makes progress, and closes
 * SERVE_IDLE_MS after the last one. */
static void slow_file_download(void)
{
    char path[1024], chunk[2048], rest[8 * SERVE_HEAD_MAX];
    open_file(path, sizeof path, 8 * SERVE_HEAD_MAX);
    int small = 4096;
    CHECK(!setsockopt(serve_proxy_test_served, SOL_SOCKET, SO_SNDBUF, &small, sizeof small));
    serve_proxy_test_ask("GET / HTTP/1.1\r\nHost: node1\r\n\r\n");
    CHECK(!unlink(path));
    serve_proxy_test_read_text(serve_proxy_test_client, chunk, sizeof chunk);
    CHECK(!strncmp(chunk, "HTTP/1.1 200 ", 13));
    for (unsigned i = 0; i < 12; i++) {
        serve_proxy_test_pump();
        test_clock_skip(11000);
        loop_drive(0);
        CHECK(!serve_proxy_test_peer_closed(serve_proxy_test_client));
        CHECK(read(serve_proxy_test_client, chunk, sizeof chunk) > 0);
    }
    serve_proxy_test_read_text(serve_proxy_test_client, rest, sizeof rest);
    uint64_t wrote = loop_now();
    serve_proxy_test_pump();
    skip_to(wrote + SERVE_IDLE_MS - 1);
    loop_drive(0);
    CHECK(!serve_proxy_test_peer_closed(serve_proxy_test_client));
    test_clock_skip(1);
    loop_drive(0);
    CHECK(serve_proxy_test_peer_closed(serve_proxy_test_client));
    serve_proxy_test_finish();
}
/* An upload with Expect: 100-continue: the backend has the head and the client no answer. */
static void start_expect_continue(void)
{
    char head[1024];
    serve_proxy_test_start("POST /api HTTP/1.1\r\nHost: node1\r\nContent-Length: 3\r\n"
                           "Expect: 100-continue\r\n\r\n");
    serve_proxy_test_accept_backend(head, sizeof head);
    CHECK(strstr(head, "expect: 100-continue\r\n"));
    serve_proxy_test_read_text(serve_proxy_test_client, head, sizeof head);
    CHECK(!*head);
}
/* The client has its 100 Continue, so its body reaches the backend. The backend sends
 * late_continue, which the client must not see a second time, then the final head. */
static void upload_after_continue(const char *late_continue)
{
    char text[1024];
    serve_proxy_test_read_text(serve_proxy_test_client, text, sizeof text);
    CHECK_STR(text, "HTTP/1.1 100 Continue\r\n\r\n");
    serve_proxy_test_send_text(serve_proxy_test_client, "abc");
    serve_proxy_test_pump();
    serve_proxy_test_read_text(serve_proxy_test_backend, text, sizeof text);
    CHECK_STR(text, "abc");
    serve_proxy_test_send_text(serve_proxy_test_backend, late_continue);
    serve_proxy_test_send_text(serve_proxy_test_backend,
                               "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    serve_proxy_test_pump();
    serve_proxy_test_read_text(serve_proxy_test_client, text, sizeof text);
    CHECK(!strncmp(text, "HTTP/1.1 200 ", 13));
    serve_proxy_test_finish();
}
static void continue_from_backend(void)
{
    start_expect_continue();
    serve_proxy_test_send_text(serve_proxy_test_backend, "HTTP/1.1 100 Continue\r\n\r\n");
    serve_proxy_test_pump();
    upload_after_continue("");
}
static void continue_after_timeout(void)
{
    start_expect_continue();
    loop_drive(SERVE_CONTINUE_MS + 100);
    upload_after_continue("HTTP/1.1 100 Continue\r\n\r\n");
}
/* A final response before the upload ends it: the client gets the response, then EOF. */
static void final_response_abandons_upload(void)
{
    char text[1024];
    start_expect_continue();
    serve_proxy_test_send_text(serve_proxy_test_backend,
                               "HTTP/1.1 417 Expectation Failed\r\nContent-Length: 1\r\n"
                               "Connection: close\r\n\r\n");
    serve_proxy_test_pump();
    serve_proxy_test_read_text(serve_proxy_test_client, text, sizeof text);
    CHECK(!strncmp(text, "HTTP/1.1 417 ", 13));
    CHECK(!serve_proxy_test_peer_closed(serve_proxy_test_client));
    serve_proxy_test_send_text(serve_proxy_test_backend, "x");
    serve_proxy_test_pump();
    serve_proxy_test_read_text(serve_proxy_test_client, text, sizeof text);
    CHECK_STR(text, "x");
    CHECK(read(serve_proxy_test_client, text, sizeof text) == 0);
    serve_proxy_test_finish();
}
static void http10_chunks(void)
{
    char head[1024];
    serve_proxy_test_start("GET /api HTTP/1.0\r\nHost: node1\r\n\r\n");
    serve_proxy_test_accept_backend(head, sizeof head);
    serve_proxy_test_send_text(serve_proxy_test_backend,
                               "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                               "3;ext=value\r\nabc\r\n2\r\nd");
    serve_proxy_test_pump();
    serve_proxy_test_read_text(serve_proxy_test_client, head, sizeof head);
    CHECK(!strncmp(head, "HTTP/1.0 200 ", 13));
    CHECK(!strstr(head, "Transfer-Encoding:"));
    CHECK_STR(strstr(head, "\r\n\r\n"), "\r\n\r\nabcd");
    serve_proxy_test_send_text(serve_proxy_test_backend, "e\r\n0\r\nX-Trailer: ignored\r\n\r\n");
    serve_proxy_test_pump();
    serve_proxy_test_read_text(serve_proxy_test_client, head, sizeof head);
    CHECK_STR(head, "e");
    CHECK(read(serve_proxy_test_client, head, sizeof head) == 0);
    serve_proxy_test_finish();
}
static void http10_local(void)
{
    const char *request = "GET / HTTP/1.0\r\nHost: node1\r\n\r\n";
    const char *status = "HTTP/1.0 200 OK\r\n";
    char path[1024], reply[1024];
    serve_proxy_test_start(request);
    serve_proxy_test_read_text(serve_proxy_test_client, reply, sizeof reply);
    CHECK(!strncmp(reply, status, strlen(status)));
    CHECK(strstr(reply, "\r\n\r\nnext"));
    serve_proxy_test_finish();

    open_file(path, sizeof path, 1);
    serve_proxy_test_ask(request);
    CHECK(!unlink(path));
    serve_proxy_test_read_text(serve_proxy_test_client, reply, sizeof reply);
    CHECK(!strncmp(reply, status, strlen(status)));
    CHECK(strstr(reply, "\r\nContent-Length: 1\r\n"));
    serve_proxy_test_finish();
}
static void http10_directory(void)
{
    enum {
        ENTRIES = 64
    };
    char path[1024], reply[4096];
    char listing[4096] =
        "<!doctype html>\n<meta name=\"viewport\" content=\"width=device-width\">\n<pre>\n";
    size_t used = strlen(listing);
    scratch_dir(path, sizeof path, "serve-listing");
    int dir = open(path, O_RDONLY | O_DIRECTORY);
    CHECK(dir >= 0);
    for (unsigned i = 0; i < ENTRIES; i++) {
        char name[16];
        fmt(name, sizeof name, "file-%02u.txt", i);
        int fd = openat(dir, name, O_CREAT | O_EXCL | O_WRONLY, 0600);
        CHECK(fd >= 0 && !close(fd));
        used += fmt(listing + used, sizeof listing - used, "<a href=\"%s\">%s</a>\n", name, name);
    }
    fmt(listing + used, sizeof listing - used, "</pre>\n");
    CHECK(strlen(listing) > STREAM_BUFFER_SIZE);

    open_path(path);
    serve_proxy_test_ask("GET / HTTP/1.0\r\nHost: node1\r\n\r\n");
    /* The listing goes out a few rows per turn of the loop. */
    for (unsigned i = 0; i < ENTRIES && !serve_proxy_test_peer_closed(serve_proxy_test_client); i++)
        serve_proxy_test_pump();
    serve_proxy_test_read_text(serve_proxy_test_client, reply, sizeof reply);
    CHECK(!strncmp(reply, "HTTP/1.0 200 OK\r\n", sizeof "HTTP/1.0 200 OK\r\n" - 1));
    CHECK(!strstr(reply, "\r\nTransfer-Encoding:") && !strstr(reply, "\r\nContent-Length:"));
    CHECK(strstr(reply, "\r\nConnection: close\r\n"));
    const char *body = strstr(reply, "\r\n\r\n");
    CHECK(body && !strcmp(body + 4, listing));
    CHECK(read(serve_proxy_test_client, reply, sizeof reply) == 0);
    serve_proxy_test_finish();

    for (unsigned i = 0; i < ENTRIES; i++) {
        char name[16];
        fmt(name, sizeof name, "file-%02u.txt", i);
        CHECK(!unlinkat(dir, name, 0));
    }
    CHECK(!close(dir) && !rmdir(path));
}
static void http10_expect(void)
{
    char reply[1024];
    serve_proxy_test_start("POST /api HTTP/1.0\r\nHost: node1\r\nContent-Length: 3\r\n"
                           "Expect: 100-continue\r\n\r\nabc");
    serve_proxy_test_accept_backend(reply, sizeof reply);
    CHECK(strstr(reply, "\r\n\r\nabc"));
    serve_proxy_test_read_text(serve_proxy_test_client, reply, sizeof reply);
    CHECK(!*reply);
    serve_proxy_test_send_text(
        serve_proxy_test_backend,
        "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    serve_proxy_test_pump();
    serve_proxy_test_read_text(serve_proxy_test_client, reply, sizeof reply);
    const char *heads = "HTTP/1.0 100 Continue\r\n\r\nHTTP/1.0 200 OK\r\n";
    CHECK(!strncmp(reply, heads, strlen(heads)));
    serve_proxy_test_finish();
}
static void absolute_form(void)
{
    static const char *const requests[] = {
        "GET http://node1.tail.test:8080/api/docs?x=1 HTTP/1.1\r\nHost: other\r\n\r\n",
        "GET https://node1.tail.test:8080/api/docs?x=1 HTTP/1.1\r\nHost: other\r\n\r\n",
        "GET http://node1.tail.test:8080/api/docs?x=1 HTTP/1.0\r\n\r\n",
    };
    for (size_t i = 0; i < sizeof requests / sizeof *requests; i++) {
        char head[1024];
        serve_proxy_test_start(requests[i]);
        serve_proxy_test_accept_backend(head, sizeof head);
        CHECK(strstr(head, "GET /base/docs?x=1 HTTP/1.1\r\n"));
        CHECK(strstr(head, "\r\nHost: node1.tail.test:8080\r\n"));
        CHECK(strstr(head, "\r\nX-Forwarded-Host: node1.tail.test:8080\r\n"));
        serve_proxy_test_finish();
    }
}
static void first_upgrade(void)
{
    char head[1024];
    serve_proxy_test_start("GET /api HTTP/1.1\r\nHost: node1\r\nConnection: upgrade\r\n"
                           "Upgrade: websocket\r\nUpgrade: h2c\r\n\r\n");
    serve_proxy_test_accept_backend(head, sizeof head);
    CHECK(strstr(head, "\r\nUpgrade: websocket\r\n") && !strstr(head, "h2c"));
    serve_proxy_test_send_text(serve_proxy_test_backend,
                               "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
                               "Upgrade: websocket\r\nUpgrade: h2c\r\n\r\n");
    serve_proxy_test_pump();
    serve_proxy_test_read_text(serve_proxy_test_client, head, sizeof head);
    CHECK(strstr(head, " 101 ") && strstr(head, "\r\nUpgrade: websocket\r\n"));
    serve_proxy_test_finish();

    serve_proxy_test_start("GET /api HTTP/1.1\r\nHost: node1\r\nConnection: upgrade\r\n"
                           "Upgrade:\r\nUpgrade: websocket\r\n\r\n");
    serve_proxy_test_accept_backend(head, sizeof head);
    CHECK(!strstr(head, "websocket"));
    serve_proxy_test_finish();
}
/* A self-made reply keeps the connection for the client's next request (LOCAL to HEAD). */
static void local_then_next(void)
{
    const char *request = "GET / HTTP/1.1\r\nHost: node1\r\n\r\n";
    char reply[1024];
    for (unsigned i = 0; i < 2; i++) {
        if (i)
            serve_proxy_test_ask(request);
        else
            serve_proxy_test_start(request);
        serve_proxy_test_pump();
        serve_proxy_test_read_text(serve_proxy_test_client, reply, sizeof reply);
        CHECK(!strncmp(reply, "HTTP/1.1 200 OK\r\n", 17) && strstr(reply, "\r\n\r\nnext"));
    }
    CHECK(!serve_proxy_test_peer_closed(serve_proxy_test_client));
    serve_proxy_test_finish();
}
/* A backend that refuses the dial gets the client a 502 (DIAL to LOCAL). */
static void refused_dial(void)
{
    CHECK(!close(serve_proxy_test_listener));
    serve_proxy_test_start("GET /api/ HTTP/1.1\r\nHost: node1\r\n\r\n");
    char reply[1024] = "";
    for (unsigned ms = 0; ms < 1000 && !*reply; ms++) {
        serve_proxy_test_pump();
        serve_proxy_test_read_text(serve_proxy_test_client, reply, sizeof reply);
    }
    CHECK(!strncmp(reply, "HTTP/1.1 502 Bad Gateway\r\n", 26));
    serve_proxy_test_finish();
}
int main(void)
{
    serve_proxy_test_listen_backend();
    backend_fails_mid_upload();
    response_head_deadline();
    slow_file_download();
    continue_from_backend();
    continue_after_timeout();
    final_response_abandons_upload();
    http10_expect();
    http10_chunks();
    http10_local();
    http10_directory();
    absolute_form();
    first_upgrade();
    local_then_next();
    refused_dial();
    return 0;
}
