/* c2n debug netmap methods and response framing. */
#include "../netmap/netmap_fixture.h"
#include "../support/check.h"
#include "../support/wrap.h"
#include "base/fmt.h"
#include "localapi/localapi.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>

static const struct netmap *published;
const struct netmap *__wrap_ipn_netmap(void)
{
    return published;
}
WRAP_STUB(ipn_netmap);

static struct ipn_c2n_reply reply_to(const char *method, const char *body)
{
    uint8_t wire[256];
    size_t n = fmt((char *)wire, sizeof wire,
                   "%s /debug/netmap HTTP/1.1\r\nHost: unused\r\nContent-Length: %zu\r\n\r\n%s",
                   method, strlen(body), body);
    return localapi_c2n(wire, n);
}
static void request(const char *method, const char *body, const char *status, const char *want)
{
    struct ipn_c2n_reply reply = reply_to(method, body);
    CHECK(reply.body && reply.len >= strlen(status) && !memcmp(reply.body, status, strlen(status)));
    const char *body_end = reply.body + reply.len;
    if (reply.read) {
        const char *piece;
        CHECK(reply.read(NULL, 0, &piece) == strlen(want));
        CHECK(!memcmp(piece, want, strlen(want)));
        CHECK(!reply.read(NULL, strlen(want), &piece));
    } else {
        CHECK(reply.len >= strlen(status) + strlen(want));
        CHECK(!memcmp(body_end - strlen(want), want, strlen(want)));
    }
    localapi_c2n_release();
}

static void streamed_netmap(void)
{
    static struct netmap map;
    static uint8_t arena[32768];
    static char text[16384];
    struct json_w w;
    json_w_init(&w, text, sizeof text);
    json_obj(&w);
    json_key(&w, "Node");
    json_obj(&w);
    json_key_i64(&w, "ID", 1);
    json_obj_end(&w);
    json_key(&w, "Peers");
    json_arr(&w);
    for (int64_t id = 2; id <= 20; id++) {
        json_obj(&w);
        json_key_i64(&w, "ID", id);
        json_obj_end(&w);
    }
    json_arr_end(&w);
    json_obj_end(&w);
    CHECK(!w.overflow);
    netmap_fixture(&map, arena, sizeof arena, text, w.len);
    published = &map;
    struct ipn_c2n_reply reply = reply_to("POST", "{\"omitFields\":[\"SelfNode\"]}");
    CHECK(reply.body && reply.read);
    size_t used = 0, chunks = 0, n;
    const char *piece;
    while ((n = reply.read(NULL, used, &piece))) {
        CHECK(n <= sizeof text - used);
        memcpy(text + used, piece, n);
        used += n;
        chunks++;
    }
    CHECK(chunks > 1);
    const char *m = json_value_member(text, used, "current", &n);
    CHECK(m);
    size_t len;
    const char *self = json_value_member(m, n, "SelfNode", &len);
    CHECK(self && json_value_is_null(self, len));
    CHECK(json_value_member(m, n, "Peers", &len) && len > 2048);
    CHECK(reply.read(NULL, 0, &piece) <= used);
    static const char update[] = "{\"Domain\":\"next.test\"}";
    netmap_apply(&map, update, sizeof update - 1);
    CHECK(reply.read(NULL, 0, &piece) == SIZE_MAX);
    localapi_c2n_release();
    published = NULL;
}

int main(void)
{
    request("GET", "", "HTTP/1.1 200 OK\r\n", "{\"current\":null}\n");
    request("DELETE", "", "HTTP/1.1 405 Method Not Allowed\r\n", "method not allowed\n");
    request("POST", "", "HTTP/1.1 400 Bad Request\r\n", "failed to decode request body: EOF\n");
    request("POST", "{\"candidate\":{}}", "HTTP/1.1 400 Bad Request\r\n",
            "failed to convert candidate MapResponse: MapResponse lacks Node\n");
    streamed_netmap();
    return 0;
}
