/* Every route this build serves answers a method outside its set with the reference's
 * status and text, and every route that restricts its methods has a case here. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/scratch.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "localapi/localapi.h"
#include "localapi/localapi_internal.h"
#include "localapi_client.h"
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* The reference's reply to method on path, a row of localapi_routes. */
struct wrong_method_case {
    const char *path, *method;
    unsigned status;
    const char *text;
};
static const struct wrong_method_case cases[] = {
    {"appc-route-info", "POST", 405, "only GET allowed"},
    {"conn25/state", "POST", 405, "GET required"},
    {"debug-capture", "GET", 405, "POST required"},
    {"debug-rejects", "POST", 405, "GET required"},
#ifndef UTS_OMIT_LOGTAIL
    {"debug-log", "GET", 405, "only POST allowed"},
#endif
    {"pins", "PUT", 405, "use GET or POST"},
    {"prefs/service-clients", "PUT", 405, "use GET or POST"},
    {"debug-peer-relay-sessions", "POST", 405, "GET required"},
    {"debug-bus-events", "POST", 405, "GET required"},
    {"debug-bus-graph", "POST", 405, "GET required"},
    {"debug-bus-queues", "POST", 405, "GET required"},
    {"debug-dial-types", "GET", 405, "only POST allowed"},
    {"debug-derp-region", "GET", 405, "POST required"},
    {"debug", "GET", 405, "POST required"},
    {"debug-rotate-disco-key", "GET", 405, "POST required"},
    {"shutdown", "GET", 405, "only POST allowed"},
    {"reload-config", "GET", 405, "use POST"},
    {"set-expiry-sooner", "GET", 405, "POST required"},
    {"disconnect-control", "GET", 405, "use POST"},
    {"alpha-set-device-attrs", "POST", 405, "only PATCH allowed"},
    {"handle-push-message", "GET", 405, "unsupported method"},
    {"set-push-device-token", "GET", 405, "unsupported method"},
    {"upload-client-metrics", "GET", 405, "unsupported method"},
    {"bugreport", "GET", 405, "only POST allowed"},
    {"logtap", "POST", 405, "GET required"},
    {"dial", "GET", 405, "POST required"},
    {"check-prefs", "GET", 405, "unsupported method"},
    {"derpmap", "POST", 400, "want GET"},
    {"services", "POST", 405, "only GET allowed"},
#ifndef UTS_OMIT_DNS
    {"dns-osconfig", "POST", 405, "only GET allowed"},
    {"dns-query", "POST", 405, "only GET allowed"},
#endif
    {"set-dns", "GET", 400, "want POST"},
    {"update/check", "POST", 405, "only GET allowed"},
    {"update/install", "GET", 405, "only POST allowed"},
    {"update/progress", "POST", 405, "only GET allowed"},
    {"set-gui-visible", "GET", 405, "use POST"},
    {"login-interactive", "GET", 400, "want POST"},
    {"logout", "GET", 400, "want POST"},
    {"reset-auth", "GET", 405, "use POST"},
#ifndef UTS_OMIT_USEEXITNODE
    {"suggest-exit-node", "PUT", 405, "want POST"},
    {"set-use-exit-node-enabled", "GET", 405, "use POST"},
#endif
    {"ping", "GET", 400, "want POST"},
    {"prefs", "POST", 405, "unsupported method"},
    {"start", "GET", 400, "want POST"},
#ifndef UTS_OMIT_SERVE
    {"query-feature", "GET", 405, "use POST"},
    {"serve-config", "PUT", 405, "method not allowed"},
#endif
    {"file-targets", "POST", 400, "want GET to list targets"},
    {"file-put/", "GET", 400, "want PUT to put file"},
    {"resume-ipn-bus", "GET", 400, "want POST"},
    {"tka/status", "POST", 405, "use GET"},
    {"tka/log", "POST", 405, "use GET"},
    {"tka/init", "GET", 405, "use POST"},
    {"tka/sign", "GET", 405, "use POST"},
    {"tka/modify", "GET", 405, "use POST"},
    {"tka/affected-sigs", "GET", 405, "use POST"},
    {"tka/disable", "GET", 405, "use POST"},
    {"tka/force-local-disable", "GET", 405, "use POST"},
    {"tka/generate-recovery-aum", "GET", 405, "use POST"},
    {"tka/cosign-recovery-aum", "GET", 405, "use POST"},
    {"tka/submit-recovery-aum", "GET", 405, "use POST"},
    {"tka/wrap-preauth-key", "GET", 405, "use POST"},
    {"tka/verify-deeplink", "GET", 405, "use POST"},
};
enum {
    CASE_COUNT = sizeof cases / sizeof cases[0]
};
static char socket_path[96];

static const struct wrong_method_case *case_for(const char *path)
{
    for (unsigned i = 0; i < CASE_COUNT; i++)
        if (!strcmp(cases[i].path, path))
            return &cases[i];
    return NULL;
}

/* Sends c's request as root and checks the status line and the http.Error body. */
static void request_wrong_method(const struct wrong_method_case *c)
{
    char request[256], body[128], status[32], reply[4096];
    fmt(request, sizeof request, "%s /localapi/v0/%s HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
        c->method, c->path);
    fmt(body, sizeof body, "\r\n\r\n%s\n", c->text);
    fmt(status, sizeof status, "HTTP/1.1 %u ", c->status);
    int fd = localapi_test_dial(socket_path, 0);
    size_t n = localapi_test_until(fd, request, body, reply, sizeof reply);
    close(fd);
    CHECK_ROW(c->path, !strncmp(reply, status, strlen(status)));
    CHECK_ROW(c->path, n >= strlen(body) && !strcmp(reply + n - strlen(body), body));
}

static void every_served_case_answers(void)
{
    for (unsigned i = 0; i < CASE_COUNT; i++)
        for (size_t r = 0; r < localapi_route_count; r++)
            if (!strcmp(localapi_routes[r].path, cases[i].path) && localapi_routes[r].serve)
                request_wrong_method(&cases[i]);
}

static void every_route_has_valid_policy(void)
{
    for (size_t i = 0; i < localapi_route_count; i++) {
        const struct localapi_route *r = &localapi_routes[i];
        CHECK_ROW(r->path, r->write_methods != 0);
        CHECK_ROW(r->path, r->write_methods == LOCALAPI_WRITE_NONE || r->denied);
        CHECK_ROW(r->path, r->wrong_method < LOCALAPI_WRONG_COUNT);
        CHECK_ROW(r->path, r->header_hook < LOCALAPI_HEADER_COUNT);
        CHECK_ROW(r->path, r->body_kind < LOCALAPI_BODY_COUNT);
        if (r->methods != LOCALAPI_ANY) {
            CHECK_ROW(r->path, r->wrong_method != LOCALAPI_WRONG_NONE);
            CHECK_ROW(r->path, case_for(r->path) != NULL);
        }
    }
}

int main(void)
{
    every_route_has_valid_policy();
    CHECK(geteuid() == 0);
    char dir[64];
    scratch_dir(dir, sizeof dir, "localapi-methods");
    CHECK(!chmod(dir, 0755));
    fmt(socket_path, sizeof socket_path, "%s/api", dir);
    CHECK(loop_init() == 0 && localapi_listen(socket_path) == 0);
    every_served_case_answers();
    scratch_remove(dir);
    return 0;
}
