/* The identity fields Serve's proxy adds for the tailnet user or Funnel, and the client fields
 * under those names, or aliases of them, that it strips. */
#define _GNU_SOURCE
#include "../support/clock.h"
#include "serve_proxy_fixture.h"
#include <string.h>

static void identity_aliases(void)
{
    char head[1024];
    serve_proxy_test_start("GET /api HTTP/1.1\r\nHost: node1\r\n"
                           "TaIlScAlE_UsEr_LoGiN: login\r\nTailscale_User-Name: name\r\n"
                           "Tailscale-User_Profile_Pic: picture\r\nTailscale_Headers_Info: info\r\n"
                           "Tailscale_User_Login_Extra: keep\r\nTailscale_Funnel_Request: keep\r\n"
                           "Tailscale_App_Capabilities: keep\r\n\r\n");
    serve_proxy_test_accept_backend(head, sizeof head);
    CHECK(!strstr(head, "tailscale_user_login:") && !strstr(head, "tailscale_user-name:"));
    CHECK(!strstr(head, "tailscale-user_profile_pic:") && !strstr(head, "tailscale_headers_info:"));
    CHECK(strstr(head, "\r\ntailscale_user_login_extra: keep\r\n"));
    CHECK(strstr(head, "\r\ntailscale_funnel_request: keep\r\n"));
    CHECK(strstr(head, "\r\ntailscale_app_capabilities: keep\r\n"));
    serve_proxy_test_finish();
}
/* The backend head of a proxied GET with extra request fields, from the user at
 * 100.64.0.1 or, with SERVE_ACCEPT_FUNNEL, through Funnel. */
static void identity_head(char *head, size_t cap, const char *fields, unsigned flags)
{
    char request[1024], json[256];
    fmt(request, sizeof request, "GET /api HTTP/1.1\r\nHost: node1\r\n%s\r\n", fields);
    fmt(json, sizeof json,
        "{\"Web\":{\"node1.tail.test:8080\":{\"Handlers\":{\"/api\":{"
        "\"Proxy\":\"http://127.0.0.1:%u\",\"AcceptAppCaps\":[\"example.com/cap\"]}}}}}",
        serve_proxy_test_backend_port);
    serve_proxy_test_open_exchange(
        json,
        "{\"Node\":{\"Name\":\"node1.tail.test.\",\"Addresses\":[\"100.64.0.9/32\"]},"
        "\"Peers\":[{\"ID\":2,\"User\":3,\"Addresses\":[\"100.64.0.1/32\"]}],"
        "\"UserProfiles\":[{\"ID\":3,\"LoginName\":\"j@example.com\"}],"
        "\"PacketFilter\":[{\"SrcIPs\":[\"100.64.0.1/32\"],\"CapGrant\":[{"
        "\"Dsts\":[\"100.64.0.9/32\"],\"CapMap\":{\"example.com/cap\":[1]}}]}]}",
        flags);
    serve_proxy_test_ask(request);
    serve_proxy_test_accept_backend(head, cap);
    serve_proxy_test_finish();
}
/* A client cannot set a field only Serve sets: whatever it sends under the name of an
 * identity field Serve emits never reaches the backend, from a user or through Funnel. */
static void identity_spoofing(void)
{
    for (unsigned flags = 0; flags <= SERVE_ACCEPT_FUNNEL; flags += SERVE_ACCEPT_FUNNEL) {
        char head[2048], fields[1024] = "", spoofed[2048];
        identity_head(head, sizeof head, "", flags);
        size_t n = 0;
        unsigned emitted = 0;
        for (const char *at = strstr(head, "\r\nTailscale-"); at;
             at = strstr(at + 2, "\r\nTailscale-")) {
            n += fmt(fields + n, sizeof fields - n, "%.*s: spoof\r\n", (int)strcspn(at + 2, ":"),
                     at + 2);
            emitted++;
        }
        CHECK(emitted == (flags ? 1 : 5));
        identity_head(spoofed, sizeof spoofed, fields, flags);
        CHECK_STR(spoofed, head);
    }
}
int main(void)
{
    serve_proxy_test_listen_backend();
    identity_spoofing();
    identity_aliases();
    CHECK(!close(serve_proxy_test_listener));
    return 0;
}
