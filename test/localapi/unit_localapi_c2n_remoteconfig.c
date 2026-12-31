/* A remote request still passes LocalAPI's host check, route lookup and method checks. */
#include "../support/check.h"
#include "../support/wrap.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "control/control.h"
#include "ipn/ipn.h"
#include "localapi/localapi.h"
#include "prefs/ipn_prefs.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static struct ipn_prefs prefs;
static struct ipn_c2n_reply reply;

const struct ipn_prefs *__wrap_ipn_current_prefs(void)
{
    return &prefs;
}
WRAP_STUB(ipn_current_prefs);

int __wrap_control_noise_post(const struct control_rpc *rpc, control_rpc_cb *done, void *ctx)
{
    static char wire[4096];
    size_t at = 0;
    for (;;) {
        const char *data;
        size_t n = rpc->read(ctx, at, &data);
        CHECK(n <= sizeof wire - at);
        if (!n)
            break;
        memcpy(wire + at, data, n);
        at += n;
    }
    reply = (struct ipn_c2n_reply){.body = wire, .len = at};
    done(ctx, 200, NULL, 0);
    loop_stop();
    return 0;
}
WRAP_STUB(control_noise_post);

static void request(const char *host, const char *method, const char *status, const char *body)
{
    uint8_t wire[256];
    size_t n = fmt((char *)wire, sizeof wire,
                   "%s /remoteapi/localapi/v0/prefs HTTP/1.1\r\nHost: %s\r\n"
                   "C2n-Handler-Timeout: 1s\r\n\r\n",
                   method, host);
    reply = localapi_c2n_handle(wire, n, "/c2n/test");
    CHECK_INT(reply.pending, prefs.remote_config);
    if (reply.pending)
        CHECK(!loop_run());
    CHECK(reply.body && reply.len >= strlen(status) + strlen(body));
    CHECK_ROW(status, !memcmp(reply.body, status, strlen(status)));
    CHECK_ROW(body, !memcmp(reply.body + reply.len - strlen(body), body, strlen(body)));
    localapi_c2n_release();
}

int main(void)
{
    CHECK(!loop_init());
    request("local-tailscaled.sock", "GET", "HTTP/1.1 403 ",
            "remote config not enabled by local machine\n");
    prefs.remote_config = 1;
    request("other", "GET", "HTTP/1.1 403 ", "invalid localapi request\n");
    request("local-tailscaled.sock", "PUT", "HTTP/1.1 405 ", "unsupported method\n");
}
