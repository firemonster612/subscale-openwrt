/* Check reference mount traversal and host qualification at the routing seam. */
#include "../netmap/netmap_fixture.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "netmap/netmap.h"
#include "proto/http1.h"
#include "serve/serve_http_internal.h"
#include "serveconfig/serve_config.h"
#include <string.h>

static struct netmap map;
static uint8_t arena[8192];
static struct serve_config config;
static struct serve_http_request request;
static void redirect_without_body(void)
{
    static struct serve_http_conn c;
    static struct serve_scratch scratch;
    strcpy(request.method, "GET");
    serve_http_enter(&c, SERVE_HTTP_HEAD); /* a plain connection's first step */
    c.exchange.done[0] = 1;
    serve_http_redirect(&c, &request, "304:/next", &scratch);
    CHECK(strstr(c.head, "304 Not Modified\r\n"));
    CHECK(strstr(c.head, "Location: /next\r\n"));
    CHECK(!strstr(c.head, "Content-Length:"));
    CHECK(!strstr(c.head, "Content-Type:"));
    const char *end = strstr(c.head, "\r\n\r\n");
    CHECK(end && (size_t)(end + 4 - c.head) == c.exchange.head_used);
    loop_timer_stop(&c.stream.timer);
}
/* Responds and returns the NUL-terminated head and body. */
static const char *respond(struct serve_http_conn *c, unsigned code, const char *body, uint64_t len)
{
    const struct http1_header h[] = {{"Content-Type", "text/plain"}, {NULL, "skipped"}};
    c->phase = SERVE_HTTP_HEAD; /* each reply answers a fresh request head */
    serve_http_respond(c, code, h, 2, body, len);
    CHECK(c->phase == SERVE_HTTP_LOCAL && c->exchange.head_used < sizeof c->head);
    c->head[c->exchange.head_used] = 0;
    loop_timer_stop(&c->stream.timer);
    return c->head;
}
static void respond_rules(void)
{
    static struct serve_http_conn c;
    c.exchange.done[0] = 1;
    const char *out = respond(&c, 200, "body", 4);
    CHECK(strstr(out, "Content-Length: 4\r\n") && strstr(out, "\r\nDate: "));
    CHECK(!strstr(out, "Connection:") && !strstr(out, "skipped") && !c.exchange.close_after);
    CHECK_STR(strstr(out, "\r\n\r\n"), "\r\n\r\nbody");
    c.exchange.is_head = 1;
    out = respond(&c, 200, "body", 4);
    CHECK(strstr(out, "Content-Length: 4\r\n") && !strcmp(strstr(out, "\r\n\r\n"), "\r\n\r\n"));
    c.exchange.is_head = 0;
    out = respond(&c, 304, "body", 4);
    CHECK(!strstr(out, "Content-Type:") && !strstr(out, "Content-Length:"));
    CHECK_STR(strstr(out, "\r\n\r\n"), "\r\n\r\n");
    out = respond(&c, 200, NULL, SERVE_BODY_UNKNOWN);
    CHECK(strstr(out, "Transfer-Encoding: chunked\r\n") && !strstr(out, "Content-Length:"));
    /* An unfinished upload, or a parsed but unwritten one, closes the connection. */
    c.exchange.done[0] = 0;
    out = respond(&c, 200, "", 0);
    CHECK(strstr(out, "Connection: close\r\n") && c.exchange.close_after);
    c.exchange.done[0] = 1;
    c.exchange.close_after = 0;
    c.exchange.valid[0] = 1;
    out = respond(&c, 200, "", 0);
    CHECK(strstr(out, "Connection: close\r\n") && c.exchange.close_after);
}
static void identity_headers(void)
{
    static struct serve_head head;
    static struct serve_http_conn c;
    struct netaddr *peer = &c.peer;
    CHECK(!netaddr_parse(peer, "100.64.0.1"));
    for (unsigned kind = 0; kind < 3; kind++) {
        char json[1024];
        size_t n =
            fmt(json, sizeof json,
                "{\"Node\":{\"ID\":1},\"Peers\":[{\"ID\":2,\"User\":%u,"
                "\"Addresses\":[\"100.64.0.1/32\"],\"Tags\":%s}],"
                "\"UserProfiles\":[{\"ID\":3,\"LoginName\":\"j@example.com\","
                "\"DisplayName\":\"Jöhn 名\",\"ProfilePicURL\":\"https://example.com/pic\"}]}",
                kind == 2 ? 4U : 3U, kind == 1 ? "[\"tag:server\"]" : "[]");
        netmap_fixture(&map, arena, sizeof arena, json, n);
        CHECK(netmap_source_node(&map, peer));
        memset(&head, 0, sizeof head);
        serve_proxy_identity(&head, &map, &c, (struct serve_view){0});
        CHECK(!head.error);
        if (kind)
            CHECK(!head.len);
        else
            CHECK_STR(head.data,
                      "Tailscale-User-Login: j@example.com\r\n"
                      "Tailscale-User-Name: =?utf-8?q?J=C3=B6hn_=E5=90=8D?=\r\n"
                      "Tailscale-User-Profile-Pic: https://example.com/pic\r\n"
                      "Tailscale-Headers-Info: https://tailscale.com/s/serve-headers\r\n");
    }
}
int main(void)
{
    const char *node = "{\"Node\":{\"Name\":\"node1.tail.test.\"}}";
    netmap_fixture(&map, arena, sizeof arena, node, strlen(node));
    const char *json = "{\"Web\":{\"node1.tail.test:8080\":{\"Handlers\":{"
                       "\"/api/\":{\"Proxy\":\"3000\"},\"/api/deep\":{\"Proxy\":\"3001\"}}}}}";
    CHECK(!serve_config_parse(&config, json, strlen(json)));
    static const struct route_case {
        const char *host, *path, *mount;
    } cases[] = {{"node1:8080", "/api", "/api/"},
                 {"node1", "/api/", "/api/"},
                 {"node1.tail.test:9", "/api/deep/a", "/api/deep"},
                 {"node1.tail.test", "/api/deepish", "/api/"},
                 {"node1", "/api/a/../deep", "/api/deep"},
                 {"node1", "/api/../missing", NULL},
                 {"node1", "/apix", NULL},
                 {"node1", "*", NULL},
                 {"other", "/api", NULL}};
    for (unsigned i = 0; i < sizeof cases / sizeof *cases; i++) {
        fmt(request.host, sizeof request.host, "%s", cases[i].host);
        fmt(request.path, sizeof request.path, "%s", cases[i].path);
        char mount[SERVE_HEAD_MAX];
        struct serve_view h =
            serve_http_handler(serve_config_view(&config), &map, &request, 8080, mount);
        CHECK(!!h.json == !!cases[i].mount);
        if (h.json)
            CHECK_STR(mount, cases[i].mount);
    }
    request.sni = "node1.tail.test";
    memset(request.host, 'x', sizeof request.host - 1);
    request.host[sizeof request.host - 1] = 0;
    memcpy(request.path, "/api/", sizeof "/api/");
    char mount[SERVE_HEAD_MAX];
    CHECK(serve_http_handler(serve_config_view(&config), &map, &request, 8080, mount).json);
    CHECK_STR(mount, "/api/");
    request.sni = NULL;
    identity_headers();
    redirect_without_body();
    respond_rules();
    fd_printf(1, "size struct serve_http_conn: %zu bytes\n", sizeof(struct serve_http_conn));
    fd_printf(1, "size struct serve_http_request: %zu bytes\n", sizeof(struct serve_http_request));
    fd_printf(1, "size struct serve_head: %zu bytes\n", sizeof(struct serve_head));
    fd_printf(1, "size struct http1: %zu bytes\n", sizeof(struct http1));
    fd_printf(1, "size struct route_case: %zu bytes\n", sizeof(struct route_case));
    return 0;
}
