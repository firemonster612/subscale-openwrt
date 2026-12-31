/* IPN bus watchers through the public socket: each has its own queue of notifications, big
 * and small, in order; slow watchers lose only their own, and never another watcher's or
 * another endpoint's room. */
#define _GNU_SOURCE
#include "../support/scratch.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "ipn/ipn.h"
#include "localapi/localapi.h"
#include "localapi/localapi_bus_queue.h"
#include "localapi/localapi_internal.h"
#include "localapi_client.h"
#include "proto/json_write.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static char path[96];
/* More than a stalled watcher's socket and output buffer take before it holds the store. */
static const size_t buffered = 1 << 20;

/* A watcher's socket and the end of what it has read, to find markers across reads. */
struct reader {
    int fd;
    size_t kept;
    char window[64 * 1024];
};

/* Reads r until marker arrives; 0 if the server ends the stream first. */
static int read_until(struct reader *r, const char *marker)
{
    size_t keep = strlen(marker);
    for (unsigned pass = 0; pass < 20000; pass++) {
        r->window[r->kept] = 0;
        if (memmem(r->window, r->kept, marker, keep))
            return 1;
        if (r->kept > keep) {
            memmove(r->window, r->window + r->kept - keep, keep);
            r->kept = keep;
        }
        ssize_t got = recv(r->fd, r->window + r->kept, sizeof r->window - 1 - r->kept, 0);
        if (got == 0 || (got < 0 && errno == ECONNRESET))
            return 0;
        if (got > 0)
            r->kept += (size_t)got;
        else {
            CHECK(errno == EAGAIN || errno == EINTR);
            loop_drive(1);
        }
    }
    fd_printf(2, "no %s after: %.200s\n", marker, r->window);
    CHECK(!"marker arrived");
    return 0;
}

/* Opens a watch with mask as uid; a slow one barely buffers and is never read until it ends. */
static void open_watch_as(struct reader *r, uid_t uid, const char *mask, int slow)
{
    r->fd = localapi_test_dial(path, uid);
    r->kept = 0;
    int size = 4096;
    CHECK(!slow || !setsockopt(r->fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof size));
    char request[128];
    fmt(request, sizeof request, "GET /localapi/v0/watch-ipn-bus?mask=%s HTTP/1.1\r\n\r\n", mask);
    CHECK(send(r->fd, request, strlen(request), MSG_NOSIGNAL) == (ssize_t)strlen(request));
    if (!slow)
        CHECK(read_until(r, "200 OK"));
    else
        loop_drive(5);
}
static void open_watch(struct reader *r, const char *mask, int slow)
{
    open_watch_as(r, 0, mask, slow);
}

/* Sends a notification whose ErrMessage starts with tag, filled out so the line the watchers
 * get is line bytes long, or just tag when line is 0. */
static void inject(const char *tag, size_t line)
{
    static char message[2 << 20];
    size_t n = fmt(message, sizeof message, "%s", tag);
    if (line) {
        char probe[512];
        struct json_w w;
        json_w_init(&w, probe, sizeof probe);
        localapi_notify_write(&w, &(struct ipn_notify){.state = -1, .err_message = ""}, NULL, 0,
                              NULL);
        size_t empty = w.len + 1; /* and json.Encoder's newline */
        CHECK(!w.overflow && line > empty + n && line - empty < sizeof message);
        memset(message + n, 'x', line - empty - n);
        n = line - empty;
        message[n] = 0;
    }
    localapi_notify(&(struct ipn_notify){.state = -1, .err_message = message});
}

/* The server ends r's body, after a last line r may still have to read: with the last chunk,
 * or by closing the connection. */
static void ends(struct reader *r, const char *last)
{
    if (last)
        CHECK(read_until(r, last));
    (void)read_until(r, "\r\n0\r\n\r\n");
    close(r->fd);
}

/* Notifications sent while a watcher is still streaming a line bigger than its output buffer
 * and socket wait their turn behind it. */
static void small_lines_wait_behind_big_one(void)
{
    struct reader r;
    open_watch(&r, "0", 0);
    inject("big-", LOCALAPI_BUS_STORE_BYTES / 4);
    inject("after-big", 0);
    inject("last", 0);
    CHECK(read_until(&r, "\"ErrMessage\":\"big-xxx"));
    CHECK(read_until(&r, "\"ErrMessage\":\"after-big\""));
    CHECK(read_until(&r, "\"ErrMessage\":\"last\""));
    close(r.fd);
}

/* A line nearly the size of the output buffer streams through it like any other. */
static void near_buffer_sized_line(void)
{
    struct reader r;
    struct json_w reply;
    localapi_json_init(&reply); /* a reply's scratch: the size of a connection's output buffer */
    open_watch(&r, "0", 0);
    inject("near-max-", reply.cap - 100);
    inject("after-near-max", 0);
    CHECK(read_until(&r, "\"ErrMessage\":\"near-max-xxx"));
    CHECK(read_until(&r, "\"ErrMessage\":\"after-near-max\""));
    close(r.fd);
}

/* Two watchers that stop reading hold big notifications; a watcher that keeps up, a new
 * watcher and a snapshot reply are unaffected, and when the store needs room only the two
 * holding its oldest bytes go. */
static void slow_watchers_lose_only_their_own(void)
{
    struct reader slow[2], live;
    open_watch(&slow[0], "0", 1);
    open_watch(&slow[1], "0", 1);
    open_watch(&live, "0", 0);
    const size_t big = LOCALAPI_BUS_STORE_BYTES / 7 * 2; /* three fit, four do not */
    const int rounds = 4 + (int)(buffered / big);        /* once the sockets are full */
    for (int i = 1; i <= rounds; i++) {
        char tag[16], done[48];
        fmt(tag, sizeof tag, "big%d-", i);
        inject(tag, big);
        fmt(tag, sizeof tag, "done%d", i);
        inject(tag, 0);
        fmt(done, sizeof done, "\"ErrMessage\":\"%s\"", tag);
        CHECK(read_until(&live, done));
        if (i != 3 || !UTS_HAS_DEBUG)
            continue;
        struct reader late;
        open_watch(&late, "2", 0); /* NotifyInitialState */
        CHECK(read_until(&late, "\"State\":"));
        close(late.fd);
        char buf[4096];
        int fd = localapi_test_dial(path, 0);
        localapi_test_until(fd, "POST /localapi/v0/debug?action=peer-disco-keys HTTP/1.1\r\n\r\n",
                            "200 OK", buf, sizeof buf);
        close(fd);
    }
    ends(&slow[0], NULL);
    ends(&slow[1], NULL);
    inject("still-live", 0);
    CHECK(read_until(&live, "\"ErrMessage\":\"still-live\""));
    close(live.fd);
}

/* A watcher without write permission that stops reading falls behind once it holds more than
 * LOCALAPI_BUS_READER_BYTES, though the store has room; root's watcher gets every line. */
static void unprivileged_watcher_holds_its_share(void)
{
    struct reader nobody, root;
    open_watch_as(&nobody, 65534, "0", 1);
    open_watch(&root, "0", 0);
    const size_t line = LOCALAPI_BUS_READER_BYTES / 2;
    for (size_t i = 1, sent = 0; sent <= buffered + LOCALAPI_BUS_READER_BYTES; i++, sent += line) {
        char tag[24], marker[48];
        fmt(tag, sizeof tag, "share%zu-", i);
        inject(tag, line);
        fmt(marker, sizeof marker, "\"ErrMessage\":\"%sxxx", tag);
        CHECK(read_until(&root, marker));
    }
    ends(&nobody, "IPN bus consumer fell behind; closing watch");
    close(root.fd);
}

/* A watcher that stops reading falls behind after its queue's worth of notifications and is
 * closed with the reference's last line; one that keeps reading gets every notification. */
static void full_queue_falls_behind(void)
{
    struct reader slow, live;
    open_watch(&slow, "0", 1);
    open_watch(&live, "0", 0);
    for (int i = 0; i < 1200; i++) {
        char tag[16], done[48];
        fmt(tag, sizeof tag, "n%d", i);
        inject(tag, 1500);
        if (i % 50 != 49)
            continue;
        fmt(done, sizeof done, "\"ErrMessage\":\"%s", tag);
        CHECK(read_until(&live, done));
    }
    ends(&slow, "IPN bus consumer fell behind; closing watch");
    close(live.fd);
}

int main(void)
{
    CHECK(geteuid() == 0);
    char dir[64];
    scratch_dir(dir, sizeof dir, "localapi-bus");
    CHECK(!chmod(dir, 0755)); /* other uids watch too */
    fmt(path, sizeof path, "%s/api", dir);
    CHECK(loop_init() == 0 && ipn_init("mem:", -1, NULL) == 0 && localapi_listen(path) == 0);
    small_lines_wait_behind_big_one();
    near_buffer_sized_line();
    slow_watchers_lose_only_their_own();
    full_queue_falls_behind();
    unprivileged_watcher_holds_its_share();
    localapi_close();
    scratch_remove(dir);
    return 0;
}
