/* logtap: at most LOGTAIL_WATCH_MAX listeners, and, through the public Unix socket, a
 * listener that stops reading loses entries while the daemon and the other listeners go on.
 * Root may hold only half the LocalAPI connection table, so the bound is checked in-process. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/scratch.h"
#include "base/fmt.h"
#include "base/log.h"
#include "base/loop.h"
#include "localapi/localapi.h"
#include "localapi_client.h"
#include "logtail/logtail.h"
#include "proto/json_write.h"
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static char path[108];
static struct loop_timer ticker;
static unsigned seq;

/* The daemon side: 20 numbered lines of about 200 bytes every 2 ms. */
static void tick(struct loop_timer *t)
{
    for (int i = 0; i < 20; i++)
        log_printf("unit line %08u %0180d", seq++, 0);
    loop_timer_set(t, 2);
}

static void ignore(void *ctx, const char *entry, size_t n)
{
    (void)ctx;
    (void)entry;
    (void)n;
}

static int dial(void)
{
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    strcpy(a.sun_path, path);
    CHECK(fd >= 0 && connect(fd, (struct sockaddr *)&a, sizeof a) == 0);
    struct timeval tv = {.tv_sec = 2};
    CHECK(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) == 0);
    return fd;
}

/* Sends req and reads until want has arrived; returns the connection. */
static int open_until(const char *req, const char *want)
{
    int fd = dial();
    CHECK(send(fd, req, strlen(req), MSG_NOSIGNAL) == (ssize_t)strlen(req));
    static char buf[8192];
    size_t n = 0;
    do {
        ssize_t got = read(fd, buf + n, sizeof buf - 1 - n);
        CHECK(got > 0);
        n += (size_t)got;
        buf[n] = 0;
    } while (!strstr(buf, want) && n + 1 < sizeof buf);
    CHECK(strstr(buf, want));
    return fd;
}

static int listener(void)
{
    return open_until("GET /localapi/v0/logtap HTTP/1.1\r\n\r\n", "[logtap connected]");
}

/* Reads up to limit bytes from a listener, or less once a line number was skipped when
 * stop_at_gap is set; returns the last line number seen and counts the numbers skipped. */
static unsigned drain(int fd, size_t limit, int stop_at_gap, unsigned *skipped)
{
    static char buf[65536];
    unsigned last = 0, have = 0;
    size_t total = 0;
    *skipped = 0;
    while (total < limit && !(stop_at_gap && *skipped)) {
        ssize_t got = read(fd, buf, sizeof buf - 1);
        CHECK(got > 0);
        total += (size_t)got;
        buf[got] = 0;
        for (char *p = buf; (p = strstr(p, "unit line ")) != NULL; p += 10) {
            unsigned v = (unsigned)strtoul(p + 10, NULL, 10);
            if (have && v > last + 1)
                *skipped += v - last - 1;
            last = v, have = 1;
        }
    }
    return last;
}

static void write_large(struct json_w *w)
{
    static char peers[110 * 1024];
    memset(peers, 'x', sizeof peers);
    json_obj(w);
    json_key(w, "Peers");
    json_str_plain(w, peers, sizeof peers);
    json_key_str(w, "Status", "complete");
    json_obj_end(w);
}

static void logtap_large_record(void)
{
    static char response[120 * 1024];
    CHECK(!loop_init() && !localapi_listen(path));
    int fd = localapi_test_dial(path, 0);
    localapi_test_until(fd, "GET /localapi/v0/logtap HTTP/1.1\r\n\r\n", "[logtap connected]",
                        response, sizeof response);
    logtail_record(1, "TailnetLock", write_large);
    localapi_test_until(fd, NULL, "\"Status\":\"complete\"", response, sizeof response);
    CHECK(strstr(response, "\"TailnetLock\":{\"Peers\":"));
    close(fd);
}

int main(void)
{
    CHECK(geteuid() == 0);
    static int ctx[LOGTAIL_WATCH_MAX + 1];
    for (int i = 0; i < LOGTAIL_WATCH_MAX; i++)
        CHECK(!logtail_watch(ignore, &ctx[i]));
    CHECK(logtail_watch(ignore, &ctx[LOGTAIL_WATCH_MAX]) < 0);
    logtail_unwatch(&ctx[1]);
    CHECK(!logtail_watch(ignore, &ctx[LOGTAIL_WATCH_MAX]));
    for (int i = 0; i <= LOGTAIL_WATCH_MAX; i++)
        logtail_unwatch(&ctx[i]);
    char dir[64];
    scratch_dir(dir, sizeof dir, "logtap");
    fmt(path, sizeof path, "%s/api", dir);
    int ready[2];
    CHECK(pipe(ready) == 0);
    pid_t server = fork();
    CHECK(server >= 0);
    if (!server) {
        close(ready[0]);
        int null = open("/dev/null", O_WRONLY);
        CHECK(null >= 0 && dup2(null, 2) == 2);
        CHECK(setenv("TS_NO_LOGS_NO_SUPPORT", "true", 1) == 0 &&
              setenv("TS_LOGS_DIR", dir, 1) == 0);
        CHECK(loop_init() == 0 && localapi_listen(path) == 0);
        logtail_start(NULL); /* uploads off: only listeners get entries */
        ticker.cb = tick;
        loop_timer_set(&ticker, 2);
        CHECK(write(ready[1], "r", 1) == 1);
        close(ready[1]);
        _exit(loop_run());
    }
    close(ready[1]);
    char b;
    CHECK(read(ready[0], &b, 1) == 1);
    close(ready[0]);

    /* stalled stops reading. The other listener still gets every entry as it is logged, the
     * daemon answers, and the stalled one has lost entries but is still connected. */
    int stalled = listener(), live = listener();
    close(open_until("POST /localapi/v0/bugreport?note=x HTTP/1.1\r\n\r\n", "BUG-"));
    unsigned skipped, first = drain(live, 200000, 0, &skipped);
    CHECK(!skipped);
    close(open_until("GET /localapi/v0/status HTTP/1.1\r\n\r\n", "200 OK"));
    unsigned later = drain(live, 400000, 0, &skipped);
    CHECK(later > first && !skipped);
    (void)drain(stalled, 4 << 20, 1, &skipped);
    CHECK(skipped);
    CHECK(recv(stalled, &b, 1, MSG_PEEK) == 1);
    close(stalled);
    close(live);
    CHECK(kill(server, SIGTERM) == 0 && waitpid(server, NULL, 0) == server);
    CHECK(!unlink(path));
    logtap_large_record();
    scratch_remove(dir);
    return 0;
}
