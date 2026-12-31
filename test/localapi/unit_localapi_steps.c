/* Encoded replies stream past the output buffer, keep their bytes once the handler's scratch
 * is gone, wait while another reply holds the shared buffer, and wait behind earlier output
 * rather than splitting. The test answers /whois (--wrap: WRAP_unit_localapi_steps). */
#define _GNU_SOURCE
#include "../support/scratch.h"
#include "../support/wrap.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "localapi/localapi.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "localapi_client.h"
#include "metrics/metrics.h"
#include "proto/json_write.h"
#include <stdint.h>

static char body[100 * 1024], scratch[sizeof body], reply[2 * sizeof body], api[96];
static struct json_w encoded; /* what the handlers answer with */
static localapi_handler *answer;
static unsigned served;
static int sending_to = -1; /* while set, the server's sends to other sockets would block */

ssize_t __real_send(int fd, const void *data, size_t len, int flags);
ssize_t __wrap_send(int fd, const void *data, size_t len, int flags)
{
    if (sending_to >= 0 && fd != sending_to) {
        errno = EAGAIN;
        return -1;
    }
    return __real_send(fd, data, len, flags);
}
WRAP_STUB(send);

void __wrap_localapi_serve_whois(struct localapi_req *r)
{
    served++;
    answer(r);
}
WRAP_STUB(localapi_serve_whois);

static void reply_encoded(struct localapi_req *r)
{
    localapi_reply_encoded(r, &encoded);
}

/* From a copy of body in scratch, which is gone once the handler returns. */
static void reply_and_clear(struct localapi_req *r)
{
    memcpy(scratch, body, encoded.len);
    struct json_w w = {.buf = scratch, .len = encoded.len, .cap = sizeof scratch};
    localapi_reply_encoded(r, &w);
    memset(scratch, 0, sizeof scratch);
}

static void hold_large_output(struct localapi_req *r)
{
    CHECK(localapi_reserve_large_reply(r));
    localapi_defer(r, NULL);
}

static int served_one(void)
{
    return served == 1;
}

/* Sends request on fd and runs the loop until handler has answered it. */
static void serve(int fd, const char *request, localapi_handler *handler)
{
    answer = handler;
    served = 0;
    CHECK(send(fd, request, strlen(request), MSG_NOSIGNAL) == (ssize_t)strlen(request));
    loop_drive_until(served_one, 2000);
}

static const char get[] = "GET /localapi/v0/whois HTTP/1.0\r\n\r\n";

/* Reads until the server closes; the last response is HTTP/1.0 with n bytes of body and a
 * newline. Returns where it starts. */
static size_t read_body(int client, size_t n)
{
    size_t got = loop_drive_recv(client, reply, sizeof reply);
    CHECK(got < sizeof reply);
    const char *last = memmem(reply, got, "HTTP/1.0 200 OK\r\n", 17);
    CHECK(last);
    const char *p = memmem(last, got - (size_t)(last - reply), "\r\n\r\n", 4);
    CHECK(p && got - (size_t)(p + 4 - reply) == n + 1);
    CHECK(!memcmp(p + 4, body, n) && p[4 + n] == '\n');
    CHECK(!close(client));
    return (size_t)(last - reply);
}

static void large_encoded(void)
{
    encoded = (struct json_w){.buf = body, .len = sizeof body, .cap = sizeof body};
    int client = localapi_test_dial(api, 0);
    serve(client, get, reply_and_clear);
    CHECK(read_body(client, sizeof body) == 0);
}

/* A keep-alive reply short enough to end in one pull stays queued while the client's socket is
 * full. The next, nearly the 32 KiB output buffer, then fits it alone but not behind the
 * first, so it waits for the buffer to drain. */
static void queued_response(void)
{
    int client = localapi_test_dial(api, 0);
    sending_to = client;
    encoded = (struct json_w){.buf = body, .len = LOCALAPI_CHUNKING_SIZE - 64, .cap = sizeof body};
    serve(client, "GET /localapi/v0/whois HTTP/1.1\r\nHost: local-tailscaled.sock\r\n\r\n",
          reply_encoded);
    encoded.len = 31 * 1024;
    serve(client, get, reply_and_clear);
    sending_to = -1;
    CHECK(read_body(client, encoded.len) > LOCALAPI_CHUNKING_SIZE &&
          !memcmp(reply, "HTTP/1.1 200 OK", 15));
}

static void large_metrics(void)
{
    if (!UTS_HAS_CLIENTMETRICS)
        return;
    for (unsigned i = 0; i < METRIC_CLIENT_VALUES; i++)
        metrics_set(i, (uint64_t)INT64_MIN);
    metrics_tun_txq_drops(0);
    metrics_appc_sample(1, 1);
    char prefix[125], upload[256], error[256];
    memset(prefix, 'z', sizeof prefix - 1);
    prefix[sizeof prefix - 1] = 0;
    for (unsigned i = 0; i < 32; i++) {
        size_t len =
            fmt(upload, sizeof upload,
                "[{\"name\":\"%s_%02u\",\"type\":\"counter\",\"value\":-9223372036854775808}]",
                prefix, i);
        CHECK(!metrics_upload(upload, len, error));
    }
    int client = localapi_test_dial(api, 0);
    static const char request[] = "GET /localapi/v0/metrics HTTP/1.0\r\n\r\n";
    CHECK(send(client, request, sizeof request - 1, MSG_NOSIGNAL) == sizeof request - 1);
    size_t got = loop_drive_recv(client, reply, sizeof reply);
    CHECK(!memcmp(reply, "HTTP/1.0 200 OK", 15));
    size_t expect = metrics_client(scratch, sizeof scratch);
    CHECK(expect < sizeof scratch);
    const char *head = memmem(reply, got, "\r\n\r\n", 4);
    CHECK(head && got - (size_t)(head + 4 - reply) == expect);
    CHECK(!memcmp(head + 4, scratch, expect));
    close(client);
}

/* Last: the holder keeps the shared output until the process ends. */
static void shared_output_busy(void)
{
    int holder = localapi_test_dial(api, 0), client = localapi_test_dial(api, 0);
    serve(holder, get, hold_large_output);
    encoded = (struct json_w){.buf = body, .len = 3072, .cap = sizeof body};
    serve(client, get, reply_encoded);
    CHECK(read_body(client, encoded.len) == 0);
    CHECK(!close(holder));
}

int main(int argc, char **argv)
{
    char dir[64];
    memset(body, 'x', sizeof body);
    scratch_dir(dir, sizeof dir, "localapi-steps");
    fmt(api, sizeof api, "%s/api", dir);
    CHECK(!loop_init() && !localapi_listen(api));
    if (argc == 1 || !strcmp(argv[1], "large"))
        large_encoded();
    if (argc == 1 || !strcmp(argv[1], "queued"))
        queued_response();
    if (argc == 1 || !strcmp(argv[1], "metrics"))
        large_metrics();
    if (argc == 1 || !strcmp(argv[1], "busy"))
        shared_output_busy();
    localapi_close();
    scratch_remove(dir);
}
