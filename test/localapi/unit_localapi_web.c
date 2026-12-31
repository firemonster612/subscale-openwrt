/* Exercise the daemon web client's identity and request boundaries. */
#include "../netmap/netmap_fixture.h"
#include "../support/check.h"
#include "../support/wrap.h"
#include "base/fmt.h"
#include "control/control.h"
#include "ipn/ipn.h"
#include "localapi/localapi_web_internal.h"
#include "prefs/ipn_prefs.h"
#include "proto/web_ui.h"
#include <string.h>

static struct netmap map;
static uint8_t arena[32768];

const struct netmap *__wrap_ipn_netmap(void)
{
    return &map;
}
WRAP_STUB(ipn_netmap);

static struct ipn_prefs prefs;

const struct ipn_prefs *__wrap_ipn_current_prefs(void)
{
    return &prefs;
}
WRAP_STUB(ipn_current_prefs);

static struct {
    control_rpc_cb *done;
    void *ctx;
    unsigned started, canceled;
} rpc;

int __wrap_control_noise_request(const struct control_rpc *req, control_rpc_cb *cb, void *ctx)
{
    CHECK_STR(req->method, "POST");
    rpc.done = cb;
    rpc.ctx = ctx;
    rpc.started++;
    return 0;
}
WRAP_STUB(control_noise_request);

void __wrap_control_noise_cancel(void *ctx)
{
    CHECK(ctx == rpc.ctx);
    rpc.canceled++;
}
WRAP_STUB(control_noise_cancel);

static void load_grants(const char *grants)
{
    char json[4096];
    size_t n = fmt(json, sizeof json,
                   "{\"Node\":{\"ID\":1,\"User\":1,\"Tags\":[\"tag:web\"],"
                   "\"Addresses\":[\"100.64.0.1/32\"]},"
                   "\"Peers\":[{\"ID\":2,\"User\":2,\"Addresses\":[\"100.64.0.2/32\"]}],"
                   "\"UserProfiles\":[{\"ID\":1},{\"ID\":2}],"
                   "\"PacketFilter\":[{\"SrcIPs\":[\"*\"],\"CapGrant\":["
                   "{\"Dsts\":[\"0.0.0.0/0\"],\"CapMap\":{\"tailscale.com/cap/webui\":%s}}]}]}",
                   grants);
    CHECK(n < sizeof json);
    netmap_fixture(&map, arena, sizeof arena, json, n);
    netmap_refilter(&map);
}

static unsigned caps(const char *grants)
{
    load_grants(grants);
    struct web_conn c = {0};
    CHECK(!netaddr_parse(&c.peer, "100.64.0.2"));
    const struct web_identity who = localapi_web_identity(&c);
    CHECK(!who.error);
    return who.caps;
}

static void accept_with_idle_connections(void)
{
    struct netaddr addr = {0};
    CHECK(!netaddr_parse(&addr, "100.64.0.2"));
    struct conn *first = localapi_web_accept(&addr);
    CHECK(first);
    for (unsigned i = 1; i < WEB_CONNECTIONS; i++)
        CHECK(localapi_web_accept(&addr));
    CHECK(localapi_web_accept(&addr) == first);
    localapi_web_stop();
}

static void auth_waiters(void)
{
    static struct web_conn request[4];
    struct web_conn *first = &request[0];
    CHECK(!netaddr_parse(&first->peer, "100.64.0.2"));
    load_grants("[{\"canEdit\":[\"ssh\"]}]");
    const struct web_identity who = localapi_web_identity(first);
    localapi_web_session_new(first, &who);
    CHECK(rpc.started == 1);
    static const char initialized[] =
        "{\"ID\":\"test\",\"URL\":\"https://control.tailscale/auth\"}";
    rpc.done(rpc.ctx, 200, initialized, sizeof initialized - 1);

    for (unsigned i = 0; i < 4; i++) {
        request[i].peer = first->peer;
        if (i)
            memcpy(request[i].cookie, first->cookie, sizeof first->cookie);
        localapi_web_session_wait(&request[i], &who);
    }
    CHECK(rpc.started == 2);
    CHECK(request[0].state == WEB_AUTH && request[1].state == WEB_AUTH &&
          request[2].state == WEB_AUTH);
    CHECK(strstr(request[3].out, "503 Service Unavailable"));
    localapi_web_close(first);
    CHECK(rpc.canceled == 0);
    static const char complete[] = " \r\n{\"Complete\":true}";
    rpc.done(rpc.ctx, 200, complete, sizeof complete - 1);
    CHECK(localapi_web_authorized(&request[1], &who));
    CHECK(strstr(request[1].out, "200 OK") && strstr(request[2].out, "200 OK"));
    for (unsigned i = 1; i < 4; i++)
        localapi_web_close(&request[i]);
    localapi_web_auth_clear();
}

static void session_pressure(void)
{
    static struct web_conn request, old;
    CHECK(!netaddr_parse(&request.peer, "100.64.0.2"));
    old.peer = request.peer;
    load_grants("[]");
    struct web_identity who = localapi_web_identity(&request);
    CHECK(!who.error && !who.caps);

    for (unsigned i = 0; i < 3; i++) {
        localapi_web_session_new(&request, &who);
        static const char initialized[] = "{\"ID\":\"test\"}";
        rpc.done(rpc.ctx, 200, initialized, sizeof initialized - 1);
        CHECK(strstr(request.out, "Set-Cookie: TS-Web-Session="));
        if (!i)
            memcpy(old.cookie, request.cookie, sizeof old.cookie);
        localapi_web_close(&request);
        request.cookie[0] = 0;
    }
    localapi_web_session_wait(&old, &who);
    CHECK(strstr(old.out, "no-browser-session"));
    localapi_web_close(&old);
    localapi_web_auth_clear();

    fmt_copy(prefs.control_url, sizeof prefs.control_url, "https://control.example.test");
    for (unsigned i = 0; i < 16; i++) {
        localapi_web_session_new(&request, &who);
        CHECK(strstr(request.out, "Set-Cookie: TS-Web-Session="));
        localapi_web_close(&request);
    }
    load_grants("[{\"canEdit\":[\"ssh\"]}]");
    who = localapi_web_identity(&request);
    CHECK(who.caps == WEB_CAP_SSH);
    localapi_web_session_new(&request, &who);
    CHECK(strstr(request.out, "Set-Cookie: TS-Web-Session="));
    localapi_web_close(&request);
    localapi_web_auth_clear();
}

static void spelling(const char *host, const char *target, const char *want)
{
    static struct web_conn request;
    memset(&request, 0, sizeof request);
    fmt_copy(request.method, sizeof request.method, "GET");
    fmt_copy(request.host, sizeof request.host, host);
    fmt_copy(request.path, sizeof request.path, target);
    CHECK(!netaddr_parse(&request.peer, "100.64.0.2"));
    localapi_web_handle(&request);
    CHECK_ROW(target, strstr(request.out, want));
    localapi_web_close(&request);
}

static void request_paths(void)
{
    const char *host = "100.100.100.100";
    spelling(host, "/%6fk?query=%GG", "204 No Content");
    spelling(host, "/api%2Fexit-nodes", "401 Unauthorized");
    spelling(host, "/ok%3fquery", "200 OK");
    spelling(host, "/%256fk", "200 OK");
    spelling(host, "/%GG", "400 Bad Request");
    spelling("router.test:5252", "/%6fk?query=%2f",
             "Location: //100.64.0.1:5252/%6fk?query=%2f\r\n");
}

int main(void)
{
    CHECK(caps("[null,{\"CanEdit\":[null,\"unknown\",\"SSH\"]}]") == WEB_CAP_SSH);
    CHECK(caps("[{\"canEdit\":[\"ssh\"]},{\"canEdit\":{\"name\":\"*\"}}]") == 0);
    CHECK(caps("[{\"canEdit\":[\"ssh\",42]}]") == 0);
    CHECK(caps("[{\"canEdit\":[\"ssh\"]},[]]") == 0);
    CHECK(caps("[{\"canEdit\":[\"ssh\\u0000x\",\"*\\u0000\"],"
               "\"canEdit\\u0000\":[\"account\"]}]") == 0);
    CHECK(caps("[{\"canEdit\":[\"ssh\"],\"CANEDIT\":null}]") == 0);
    accept_with_idle_connections();
    auth_waiters();
    session_pressure();
    request_paths();
    return 0;
}
