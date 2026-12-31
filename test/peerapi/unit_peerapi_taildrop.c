/* Exercise Taildrop upload deadlines and rate floor, duplicate completion, streamed replies
 * and partial listings. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/clock.h"
#include "../support/scratch.h"
#include "../support/send_fault.h"
#include "../support/wrap.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/parse.h"
#include "base/sock.h"
#include "conn/conn.h"
#include "peerapi/peerapi.h"
#include "peerapi_tun.h"
#include "proto/json_write.h"
#include "taildrop/taildrop.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

static unsigned readdirs;
struct dirent *__real_readdir(DIR *dir);
struct dirent *__wrap_readdir(DIR *dir)
{
    readdirs++;
    return __real_readdir(dir);
}
WRAP_STUB(readdir);

/* Peers: n2 at 127.0.0.2, n3 at 127.0.0.3, and x.n2 at 127.0.0.4. */
static int connect_from(const char *source, uint16_t port)
{
    struct netaddr to = {.family = AF_INET, .ip = {127, 0, 0, 1}, .port = port};
    return peerapi_test_dial(source, &to);
}
static int upload_from(const char *source, uint16_t port, const char *name, const char *body,
                       int64_t offset)
{
    int fd = connect_from(source, port);
    char wire[256];
    size_t n = fmt(wire, sizeof wire,
                   "PUT /v0/put/%s HTTP/1.1\r\nHost: peer\r\nContent-Length: 2\r\n"
                   "Range: bytes=%lld-\r\n\r\n%s",
                   name, (long long)offset, body);
    CHECK(write(fd, wire, n) == (ssize_t)n);
    return fd;
}
static int upload(uint16_t port, const char *name, const char *body, int64_t offset)
{
    return upload_from("127.0.0.2", port, name, body, offset);
}
/* The block hashes of resume.txt's 70000-byte partial. */
static const char hashes[] =
    "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n"
    "{\"checksum\":\"ab3fe811648bab10805c43200b9353d188a57956d43e0dbad14b75c7ffb5d2ed\","
    "\"algo\":\"sha256\",\"size\":65536}\n"
    "{\"checksum\":\"36d7a33b1282c6ee0bcb6ae1a9a1836989379855fe7dadb4b255b39179aa1fbb\","
    "\"algo\":\"sha256\",\"size\":4464}\n";
/* Read to EOF, including replies sent a piece at a time. */
static size_t read_reply(int fd, char *reply, size_t cap)
{
    size_t used = 0;
    int eof = 0;
    for (unsigned j = 0; j < 100 && !eof; j++) {
        loop_drive(10);
        CHECK(used < cap);
        ssize_t n = recv(fd, reply + used, cap - used, MSG_DONTWAIT);
        if (n < 0) {
            CHECK(errno == EAGAIN || errno == EINTR);
            continue;
        }
        used += (size_t)n;
        eof = !n;
    }
    CHECK(eof);
    close(fd);
    return used;
}
/* Send request from source and read the whole reply, NUL-terminated. */
static size_t exchange(const char *source, uint16_t port, const char *request, char *reply,
                       size_t cap)
{
    int fd = connect_from(source, port);
    CHECK(write(fd, request, strlen(request)) == (ssize_t)strlen(request));
    size_t n = read_reply(fd, reply, cap - 1);
    reply[n] = 0;
    return n;
}
static size_t get_hashes(uint16_t port, char *reply, size_t cap)
{
    return exchange("127.0.0.2", port, "GET /v0/put/resume.txt HTTP/1.1\r\nHost: peer\r\n\r\n",
                    reply, cap);
}

static void check_upload(int fd, unsigned status, const char *body)
{
    char reply[1024], prefix[24];
    size_t n = read_reply(fd, reply, sizeof reply - 1);
    reply[n] = 0;
    n = fmt(prefix, sizeof prefix, "HTTP/1.1 %u ", status);
    CHECK(!strncmp(reply, prefix, n));
    const char *head_end = strstr(reply, "\r\n\r\n");
    CHECK(head_end && !strcmp(head_end + 4, body));
}

static void upload_results(uint16_t port, const char *dir)
{
    struct taildrop_upload *held, *other;
    taildrop_reconfig(0, "");
    check_upload(upload(port, "disabled", "ok", 0), 403,
                 "Taildrop disabled; no storage directory\n");
    taildrop_reconfig(1, "one@example.com");
    CHECK(!taildrop_begin(&held, "n2", "held", 0, -1));
    CHECK(!taildrop_begin(&other, "n3", "other", 0, -1));
    static const struct {
        const char *name;
        unsigned status;
        const char *body;
    } cases[] = {
        {"bad%2Fname", 400, "invalid filename\n"},
        {"held", 409, "file already exists\n"},
        {"busy", 503, "too many incoming transfers\n"},
    };
    for (unsigned i = 0; i < sizeof cases / sizeof *cases; i++)
        check_upload(upload(port, cases[i].name, "ok", 0), cases[i].status, cases[i].body);
    taildrop_abort(held);
    taildrop_abort(other);
    check_upload(upload(port, "offset", "ok", 1), 500, "Taildrop file operation failed\n");
    struct rlimit saved, limit;
    CHECK(!getrlimit(RLIMIT_FSIZE, &saved));
    limit = saved;
    limit.rlim_cur = 0;
    void (*on_sigxfsz)(int) = signal(SIGXFSZ, SIG_IGN);
    CHECK(on_sigxfsz != SIG_ERR && !setrlimit(RLIMIT_FSIZE, &limit));
    check_upload(upload(port, "write-error", "ok", 0), 500, "write: no space left on device\n");
    CHECK(!setrlimit(RLIMIT_FSIZE, &saved) && signal(SIGXFSZ, on_sigxfsz) != SIG_ERR);

    int interrupted = upload(port, "finish-error", "", 0);
    loop_drive(10);
    char path[1024];
    fmt(path, sizeof path, "%s/files/one-example.com-uid-1/finish-error.n2.partial", dir);
    CHECK(!unlink(path) && write(interrupted, "ok", 2) == 2);
    check_upload(interrupted, 500, "Taildrop file operation failed\n");
    check_upload(upload(port, "written", "ok", 0), 200, "{}\n");
    char error[TAILDROP_ERROR_SIZE];
    CHECK(!taildrop_delete("written", error));
}

static unsigned ticks;
static void tick(void)
{
    ticks++;
    test_clock_skip(1000);
}
/* The reference's http.Server sets no write deadline; ours closes a reply only after
 * 10 s without progress. Here every write moves the clock 1 s. */
static void slow_stream(uint16_t port)
{
    char reply[1024];
    ticks = 0;
    send_fault_fragment = 17;
    send_fault_each = tick;
    size_t used = get_hashes(port, reply, sizeof reply);
    send_fault_each = NULL;
    send_fault_fragment = 0;
    CHECK(ticks > 10);
    CHECK(used == sizeof hashes - 1 && !memcmp(reply, hashes, used));
}
static void resume(uint16_t port)
{
    struct taildrop_upload *u;
    CHECK(!taildrop_begin(&u, "n2", "resume.txt", 0, -1));
    uint8_t data[1024];
    memset(data, 'r', sizeof data);
    for (size_t left = 70000; left;) {
        size_t n = left < sizeof data ? left : sizeof data;
        CHECK(!taildrop_write(u, data, n));
        left -= n;
    }
    taildrop_abort(u);
    static const unsigned fragments[] = {17, 0, 1, 79, 257};
    for (unsigned i = 0; i < sizeof fragments / sizeof *fragments; i++) {
        send_fault_fragment = fragments[i];
        send_fault_calls = send_fault_short = send_fault_blocked = 0;
        char reply[1024];
        size_t used = get_hashes(port, reply, sizeof reply);
        if (used != sizeof hashes - 1)
            fd_printf(2, "resume reply: got %zu bytes, expected %zu\n", used, sizeof hashes - 1);
        CHECK(used == sizeof hashes - 1 && !memcmp(reply, hashes, used));
        if (send_fault_fragment && send_fault_fragment < 79)
            CHECK(send_fault_short && send_fault_blocked);
        send_fault_fragment = 0;
    }
}
static void duplicate(uint16_t port)
{
    static const uint8_t zeros[4096];
    for (unsigned i = 0; i < 2; i++) {
        struct taildrop_upload *u;
        CHECK(!taildrop_begin(&u, "n2", "duplicate", 0, -1));
        for (unsigned j = 0; j < 16; j++)
            CHECK(!taildrop_write(u, zeros, sizeof zeros));
        if (!i) {
            CHECK(!taildrop_write(u, (const uint8_t *)"ok", 2));
            CHECK(!taildrop_finish(u));
        } else
            taildrop_abort(u);
    }
    check_upload(upload(port, "duplicate", "ok", 65536), 200, "{}\n");
    char cursor[TAILDROP_NAME_SIZE] = "";
    int64_t size;
    CHECK(taildrop_list(cursor, &size) == TAILDROP_LIST_ENTRY && !strcmp(cursor, "duplicate"));
    CHECK(size == 65538 && taildrop_list(cursor, &size) == TAILDROP_LIST_END);
    char error[TAILDROP_ERROR_SIZE];
    CHECK(!taildrop_delete("duplicate", error));
}
static void inbox_file(const char *dir, const char *name, int create)
{
    char path[1024];
    fmt(path, sizeof path, "%s/files/one-example.com-uid-1/%s", dir, name);
    if (!create) {
        CHECK(!unlink(path));
        return;
    }
    int fd = open(path, O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
    CHECK(fd >= 0 && !close(fd));
}
static const char list_request[] = "GET /v0/put/ HTTP/1.1\r\nHost: peer\r\n\r\n";
/* A sender's listing reads the inbox once however many partials it holds; the reference's
 * reads it once too. The id x.n2 does not list n2's partial of a file named secret.x. */
static void listing(uint16_t port, const char *dir)
{
    enum {
        N = 300
    };
    char name[64];
    for (unsigned i = 0; i < N; i++) {
        fmt(name, sizeof name, "f%04u.n2.partial", i);
        inbox_file(dir, name, 1);
    }
    static char reply[16384];
    readdirs = 0;
    exchange("127.0.0.2", port, list_request, reply, sizeof reply);
    fd_printf(2, "listing %u partials: %u readdir calls\n", N, readdirs);
    CHECK(readdirs <= N + 16); /* N, the earlier tests' partials, ".", ".." and the end */
    unsigned listed = 0;
    for (const char *p = strstr(reply, "\r\n\r\n"); p && (p = strstr(p, "\"f")); p++)
        listed++;
    CHECK(listed == N && strstr(reply, "\r\n\r\n[\"") && strstr(reply, "\"]\n"));
    for (unsigned i = 0; i < N; i++) {
        fmt(name, sizeof name, "f%04u.n2.partial", i);
        inbox_file(dir, name, 0);
    }
    inbox_file(dir, "secret.x.n2.partial", 1);
    exchange("127.0.0.4", port, list_request, reply, sizeof reply);
    const char *body = strstr(reply, "\r\n\r\n");
    CHECK(body && !strcmp(body + 4, "null\n"));
    inbox_file(dir, "secret.x.n2.partial", 0);
}
/* A Host trailer does not stand in for the request's Host header. */
static void host_trailer(uint16_t port)
{
    char reply[1024];
    exchange("127.0.0.2", port,
             "GET /v0/put/ HTTP/1.1\r\nHost: evil.example\r\nTransfer-Encoding: chunked\r\n\r\n"
             "0\r\nHost: peer\r\n\r\n",
             reply, sizeof reply);
    CHECK(!strncmp(reply, "HTTP/1.1 403 ", 13));
}
/* One byte every 9 s beats the idle limit but not the rate floor: the upload ends with 408
 * after its first minute. A steady 2 KiB/s upload goes on. */
static void rate_floor(uint16_t port)
{
    static const char head[] = "PUT /v0/put/%s HTTP/1.1\r\nHost: peer\r\n"
                               "Content-Length: 1048576\r\n\r\n";
    char wire[256];
    int trickle = connect_from("127.0.0.2", port), steady = connect_from("127.0.0.3", port);
    size_t n = fmt(wire, sizeof wire, head, "trickle");
    CHECK(write(trickle, wire, n) == (ssize_t)n);
    n = fmt(wire, sizeof wire, head, "steady");
    CHECK(write(steady, wire, n) == (ssize_t)n);
    static const uint8_t block[2048];
    for (unsigned second = 0; second < 130; second++) {
        if (second % 9 == 0 && second <= 63) /* the byte at 63 s closes the first minute */
            CHECK(send(trickle, "x", 1, MSG_NOSIGNAL) == 1);
        CHECK(write(steady, block, sizeof block) == sizeof block);
        loop_drive(10);
        test_clock_skip(1000);
    }
    loop_drive(10);
    char reply[1024];
    ssize_t got = recv(trickle, reply, sizeof reply - 1, MSG_DONTWAIT);
    CHECK(got > 0);
    reply[got] = 0;
    CHECK(!strncmp(reply, "HTTP/1.1 408 ", 13) && strstr(reply, "upload too slow\n"));
    CHECK(recv(steady, reply, sizeof reply, MSG_DONTWAIT) < 0 && errno == EAGAIN);
    close(trickle);
    close(steady);
    loop_drive(10);
}
int main(void)
{
    CHECK(!loop_init());
    static struct netmap map;
    static uint8_t arena[8192];
    const char policy[] = "{\"Node\":{\"ID\":1,\"User\":1,\"Addresses\":[\"127.0.0.1/32\"],"
                          "\"CapMap\":{\"https://tailscale.com/cap/file-sharing\":[]}},"
                          "\"Peers\":[{\"ID\":2,\"StableID\":\"n2\",\"User\":1,"
                          "\"Addresses\":[\"127.0.0.2/32\"]},"
                          "{\"ID\":3,\"StableID\":\"n3\",\"User\":1,"
                          "\"Addresses\":[\"127.0.0.3/32\"]},"
                          "{\"ID\":4,\"StableID\":\"x.n2\",\"User\":1,"
                          "\"Addresses\":[\"127.0.0.4/32\"]}]}";
    netmap_fixture(&map, arena, sizeof arena, policy, sizeof policy - 1);
    char dir[768], path[1024], services[1024];
    scratch_dir(dir, sizeof dir, "peerapi-taildrop");
    taildrop_init(dir, "");
    peerapi_tun_init();
    static struct ipn_prefs prefs;
    prefs.persist.user_profile.id = 1;
    strcpy(prefs.persist.user_profile.login_name, "one@example.com");
    /* The daemon's taildrop service row (app/daemon.c) runs before PeerAPI's. */
    taildrop_reconfig(prefs.persist.user_profile.id, prefs.persist.user_profile.login_name);
    CHECK(peerapi_reconfig(&map, &prefs));
    struct json_w w;
    json_w_init(&w, services, sizeof services - 1);
    json_obj(&w);
    peerapi_services(&w, NULL);
    json_obj_end(&w);
    services[w.len] = 0;
    char *value = strstr(services, "\"Port\":");
    CHECK(value);
    uint64_t port;
    value += 7;
    CHECK(!parse_u64(value, strspn(value, "0123456789"), 10, &port));
    int idle = upload((uint16_t)port, "idle", "", 0);
    int progressing = upload_from("127.0.0.3", (uint16_t)port, "progressing", "", 0);
    loop_drive(10);
    test_clock_skip(6000);
    CHECK(write(progressing, "x", 1) == 1);
    loop_drive(10);
    test_clock_skip(5000);
    loop_drive(10);
    char reply[1024];
    CHECK(recv(idle, reply, sizeof reply, MSG_DONTWAIT) == 0);
    CHECK(recv(progressing, reply, sizeof reply, MSG_DONTWAIT) < 0 && errno == EAGAIN);
    int complete = upload((uint16_t)port, "complete", "ok", 0);
    loop_drive(10);
    ssize_t n = recv(complete, reply, sizeof reply - 1, MSG_DONTWAIT);
    CHECK(n > 0);
    reply[n] = 0;
    CHECK(strstr(reply, "200 OK"));
    test_clock_skip(5000);
    loop_drive(10);
    CHECK(recv(progressing, reply, sizeof reply, MSG_DONTWAIT) == 0);
    close(idle);
    close(progressing);
    close(complete);
    char error[TAILDROP_ERROR_SIZE];
    CHECK(!taildrop_delete("complete", error));
    upload_results((uint16_t)port, dir);
    duplicate((uint16_t)port);
    resume((uint16_t)port);
    slow_stream((uint16_t)port);
    listing((uint16_t)port, dir);
    host_trailer((uint16_t)port);
    rate_floor((uint16_t)port);
    peerapi_reconfig(NULL, NULL);
    taildrop_reconfig(0, "");
    const char *names[] = {
        "idle.n2.partial",        "progressing.n3.partial", "resume.txt.n2.partial",
        "held.n2.partial",        "other.n3.partial",       "offset.n2.partial",
        "write-error.n2.partial", "trickle.n2.partial",     "steady.n3.partial"};
    for (unsigned i = 0; i < sizeof names / sizeof *names; i++) {
        fmt(path, sizeof path, "%s/files/one-example.com-uid-1/%s", dir, names[i]);
        CHECK(!unlink(path));
    }
    fmt(path, sizeof path, "%s/files/one-example.com-uid-1", dir);
    CHECK(!rmdir(path));
    fmt(path, sizeof path, "%s/files", dir);
    CHECK(!rmdir(path) && !rmdir(dir));
    return 0;
}
