/* /status and the Status member of a watch's InitialStatus are one ipnstate.Status: for one
 * netmap, the stream's tab-indented body is localapi_status_write's JSON indented. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/check.h"
#include "../support/scratch.h"
#include "../support/wrap.h"
#include "base/fmt.h"
#include "base/key.h"
#include "base/loop.h"
#include "ipn/ipn.h"
#include "localapi/localapi.h"
#include "localapi/localapi_internal.h"
#include "localapi_client.h"
#include "proto/json_write.h"
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static struct netmap nm;
static uint8_t arena[16384];

const struct netmap *__wrap_ipn_netmap(void)
{
    return &nm;
}
WRAP_STUB(ipn_netmap);

/* Self (user 1) and three peers of users 1, 2 and 3, listed out of key order. */
static void load_map(void)
{
    static const char format[] =
        "{\"Node\":{\"ID\":1,\"User\":1,\"Name\":\"self.ts.net.\",\"Key\":\"%s\","
        "\"Addresses\":[\"100.64.0.1/32\"]},\"Peers\":["
        "{\"ID\":4,\"User\":3,\"Name\":\"c.ts.net.\",\"Key\":\"%s\","
        "\"Addresses\":[\"100.64.0.4/32\"]},"
        "{\"ID\":2,\"User\":1,\"Name\":\"a.ts.net.\",\"Key\":\"%s\","
        "\"Addresses\":[\"100.64.0.2/32\"]},"
        "{\"ID\":3,\"User\":2,\"Name\":\"b.ts.net.\",\"Key\":\"%s\","
        "\"Addresses\":[\"100.64.0.3/32\",\"fd7a:115c:a1e0::3/128\"]}],"
        "\"UserProfiles\":[{\"ID\":1,\"LoginName\":\"one@example.com\"},"
        "{\"ID\":2,\"LoginName\":\"two@example.com\"},{\"ID\":3,\"LoginName\":\"three\"}]}";
    char keys[4][KEY_NODE_TEXT_MAX], json[2048];
    for (unsigned i = 0; i < 4; i++) {
        struct node_public k = {{(uint8_t)(0x40 - 0x10 * i)}};
        key_node_text(keys[i], &k);
    }
    size_t n = fmt(json, sizeof json, format, keys[0], keys[1], keys[2], keys[3]);
    CHECK(n < sizeof json - 1);
    netmap_fixture(&nm, arena, sizeof arena, json, n);
}

/* The body of an HTTP/1.0 GET of path, which ends at close and has no chunks. */
static size_t status_body(const char *socket_path, const char *path, char *out, size_t cap)
{
    static char reply[65536];
    char request[256];
    fmt(request, sizeof request, "GET /localapi/v0/%s HTTP/1.0\r\n\r\n", path);
    int fd = localapi_test_dial(socket_path, 0);
    size_t n = localapi_test_until(fd, request, "\r\n\r\n", reply, sizeof reply);
    for (unsigned pass = 0; pass < 2000; pass++) {
        ssize_t got = recv(fd, reply + n, sizeof reply - 1 - n, MSG_DONTWAIT);
        if (!got)
            break;
        if (got > 0)
            n += (size_t)got;
        else
            loop_drive(1);
    }
    close(fd);
    reply[n] = 0;
    CHECK(!strncmp(reply, "HTTP/1.0 200 OK", 15));
    const char *body = strstr(reply, "\r\n\r\n") + 4;
    size_t len = n - (size_t)(body - reply);
    CHECK(len < cap);
    memcpy(out, body, len + 1);
    return len;
}

/* The /status body for peers equals localapi_status_write's JSON indented with tabs. */
static void same_status(const char *socket_path, const char *path, int peers)
{
    static char body[32768], compact[32768], indented[32768];
    size_t len = status_body(socket_path, path, body, sizeof body);
    struct json_w w;
    json_w_init(&w, compact, sizeof compact);
    localapi_status_write(&w, peers);
    CHECK(!w.overflow);
    size_t n = json_indent(indented, sizeof indented - 2, compact, w.len, "\t");
    CHECK(n != (size_t)-1);
    indented[n++] = '\n';
    indented[n] = 0;
    CHECK_ROW(path, len == n && !memcmp(body, indented, n));
    /* The map reached both writers: users always, peers only when asked for. */
    CHECK_ROW(path, strstr(body, "one@example.com") != NULL);
    CHECK_ROW(path, (strstr(body, "c.ts.net") != NULL) == peers);
}

int main(void)
{
    CHECK(geteuid() == 0);
    load_map();
    char dir[64], path[96];
    scratch_dir(dir, sizeof dir, "localapi-status-writers");
    fmt(path, sizeof path, "%s/api", dir);
    CHECK(loop_init() == 0 && localapi_listen(path) == 0);
    same_status(path, "status", 1);
    same_status(path, "status?peers=false", 0);
    scratch_remove(dir);
    return 0;
}
