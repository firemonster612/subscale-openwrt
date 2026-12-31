/* bugreport --diagnose over the LocalAPI socket, with a stub doctor of 1,000 lines a run and
 * logtail's uploads held by the test: each request's marker precedes its run, every line
 * reaches the log server once and in order through the paced ring, a request made during
 * a run gets a full run after it, and a recording client that leaves mid-run stops its run
 * and still logs its end marker. Then record=t, any ParseBool true, records too. */
#define _GNU_SOURCE
#include "../logtail/logtail_held_fixture.h"
#include "../support/scratch.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "doctor/doctor.h"
#include "localapi/localapi.h"
#include "localapi_client.h"
#include "logtail/logtail.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

enum {
    LINES = 1000,
    CLIENTS = 4, /* A, B during A's run, C recording and leaving mid-run, then D */
    TICK_MS = 10 /* one upload per tick: slower than the doctor, so steps wait for room */
};

/* The stub doctor: run r logs "run r line i" and padding, eight lines a step. */
static doctor_logf *sink;
static void *sink_ctx;
static unsigned runs, next_line;
static int active;
enum doctor_start_result doctor_start(doctor_logf *logf, void *ctx)
{
    if (active)
        return DOCTOR_BUSY;
    active = 1;
    sink = logf;
    sink_ctx = ctx;
    next_line = 0;
    runs++;
    return DOCTOR_STARTED;
}
enum doctor_progress doctor_step(const struct netmap *map)
{
    (void)map;
    for (unsigned i = 0; active && i < DOCTOR_STEP_LINES && next_line < LINES; i++) {
        char line[300];
        fmt(line, sizeof line, "run %u line %u %0200d", runs - 1, next_line++, 0);
        sink(sink_ctx, line);
    }
    if (active && next_line < LINES)
        return DOCTOR_MORE;
    active = 0;
    return DOCTOR_DONE;
}
void doctor_stop(void)
{
    active = 0;
}

/* What reached the log server, by position in upload order. */
static unsigned position, dropped, out_of_order, lines[CLIENTS], end_at;
static unsigned first_at[CLIENTS], last_at[CLIENTS], marker_at[CLIENTS], markers;
static char marker[CLIENTS][160];
static void uploaded(const char *text)
{
    unsigned run, i;
    position++;
    if (strstr(text, "logs dropped"))
        dropped++;
    if (!strncmp(text, "user bugreport: BUG-", 20) && markers < CLIENTS) {
        fmt(marker[markers], sizeof *marker, "%.*s", (int)strcspn(text + 16, "\n"), text + 16);
        marker_at[markers++] = position;
    } else if (!strncmp(text, "user bugreport end: ", 20)) {
        end_at = position;
    } else if (sscanf(text, "diag: run %u line %u", &run, &i) == 2 && run < CLIENTS) {
        out_of_order += i != lines[run];
        if (!lines[run]++)
            first_at[run] = position;
        last_at[run] = position;
    }
}

static char path[108];
static int client[CLIENTS] = {-1, -1, -1, -1};
static char reply[CLIENTS][512];
static size_t reply_len[CLIENTS];
static unsigned phase, ticks;

static int dial(const char *query, const char *headers)
{
    int fd = localapi_test_dial(path, 0);
    char request[256];
    size_t n = fmt(request, sizeof request, "POST /localapi/v0/bugreport?%s HTTP/1.1\r\n%s\r\n",
                   query, headers);
    CHECK(send(fd, request, n, MSG_NOSIGNAL) == (ssize_t)n);
    return fd;
}
/* The reply's body, or NULL until it has arrived. */
static const char *body(unsigned k)
{
    if (client[k] >= 0) {
        ssize_t got = read(client[k], reply[k] + reply_len[k], sizeof reply[k] - 1 - reply_len[k]);
        reply_len[k] += got > 0 ? (size_t)got : 0;
    }
    const char *b = strstr(reply[k], "\r\n\r\n");
    return b && strchr(b + 4, '\n') ? b + 4 : NULL;
}

static void tick(struct loop_timer *t)
{
    logtail_flush();
    logtail_held_release(uploaded);
    switch (phase) {
    case 0:
        client[0] = dial("diagnose=true", "");
        phase++;
        break;
    case 1:
        if (lines[0] >= 300) {
            client[1] = dial("diagnose=true", "");
            phase++;
        }
        break;
    case 2:
        if (body(0) && body(1)) {
            client[2] = dial("diagnose=true&record=true", "Content-Length: 1\r\n");
            phase++;
        }
        break;
    case 3:
        if (lines[2] >= 300) {
            close(client[2]);
            client[2] = -1;
            client[3] = dial("diagnose=true", "");
            phase++;
        }
        break;
    default:
        if (body(3) && lines[3] == LINES && end_at) {
            loop_stop();
            return;
        }
    }
    if (++ticks * TICK_MS > 30000) {
        loop_stop();
        return;
    }
    loop_timer_set(t, TICK_MS);
}

static int replied_marker(unsigned k, unsigned m)
{
    const char *b = body(k);
    size_t n = strlen(marker[m]);
    return b && !strncmp(b, marker[m], n) && b[n] == '\n';
}

/* record=t is a ParseBool true, so it records like record=true: a reply holding the start
 * and end markers, read until the server closes. */
static void record_spelled_t(void)
{
    static const char request[] = "POST /localapi/v0/bugreport?record=t HTTP/1.1\r\n"
                                  "Content-Length: 0\r\nConnection: close\r\n\r\n";
    char got[1024] = {0};
    int fd = localapi_test_dial(path, 0);
    CHECK(send(fd, request, sizeof request - 1, MSG_NOSIGNAL) == (ssize_t)sizeof request - 1);
    CHECK(loop_drive_recv(fd, got, sizeof got - 1) < sizeof got - 1);
    close(fd);
    const char *start = strstr(got, "\r\n\r\nBUG-");
    CHECK(start && strstr(start + 4, "\nBUG-"));
}

int main(void)
{
    CHECK(geteuid() == 0); /* root may read and write over LocalAPI */
    char dir[64];
    scratch_dir(dir, sizeof dir, "bugreport");
    fmt(path, sizeof path, "%s/api", dir);
    int saved = dup(2), null = open("/dev/null", O_WRONLY);
    CHECK(saved >= 0 && null >= 0 && dup2(null, 2) == 2); /* 4,000 diag lines */
    CHECK(loop_init() == 0 && localapi_listen(path) == 0);
    logtail_start("http://127.0.0.1:1");
    struct loop_timer timer = {.cb = tick};
    loop_timer_set(&timer, TICK_MS);
    CHECK(loop_run() == 0);
    CHECK(dup2(saved, 2) == 2);
    record_spelled_t();
    scratch_remove(dir);

    CHECK(phase == 4 && markers == CLIENTS && !dropped && !out_of_order);
    CHECK(lines[0] == LINES && lines[1] == LINES && lines[3] == LINES);
    CHECK(lines[2] > 0 && lines[2] < LINES && end_at > last_at[2]);
    for (unsigned k = 0; k < CLIENTS; k++)
        CHECK(marker_at[k] < first_at[k]);
    CHECK(first_at[0] < marker_at[1] && marker_at[1] < last_at[0]);
    CHECK(last_at[0] < first_at[1] && last_at[1] < first_at[2] && last_at[2] < first_at[3]);
    CHECK(replied_marker(0, 0) && replied_marker(1, 1) && replied_marker(3, 3));
    return 0;
}
