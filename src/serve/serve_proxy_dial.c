/* Resolve and dial HTTP proxy backends within SERVE_DIAL_MS, starting TLS for https ones. */
#include "base/loop.h"
#include "base/resolve.h"
#include "conn/conn.h"
#include "serve/serve_h2.h"
#include "serve/serve_http_internal.h"
#include "serve/serve_internal.h"
#include "serve/serve_tls.h"
#include <stddef.h>
#include <stdint.h>

/* 1 leaves the request on the normal dial or HTTP/1.1 path. */
static int start_h2(struct serve_http_conn *c)
{
    int opened = serve_h2_backend_open(c);
    if (opened < 0)
        serve_http_error(c, 502);
    else if (!opened) {
        serve_http_enter(c, SERVE_HTTP_H2_BACKEND);
        loop_timer_stop(&c->stream.timer);
        serve_http_wake(c);
    }
    return opened;
}

static void connected(struct conn *back, unsigned events)
{
    struct serve_http_conn *c =
        container_of(back, struct serve_http_conn, stream.relay.side[SERVE_BACKEND]);
    if (events == CONN_HUP) {
        serve_close(&c->stream, SERVE_BACKEND);
        if (serve_stream_dial(&c->stream))
            serve_http_error(c, 502);
        return;
    }
    if (c->backend.scheme != SERVE_BACKEND_HTTP && !serve_tls_name(&c->stream, SERVE_BACKEND) &&
        serve_tls_client(&c->stream, c->backend.name,
                         c->backend.scheme == SERVE_BACKEND_HTTPS_INSECURE)) {
        serve_http_error(c, 502);
        return;
    }
    enum serve_step handshake = serve_tls_handshake(&c->stream, SERVE_BACKEND);
    if (handshake == SERVE_STEP_FAILED)
        serve_http_error(c, 502);
    else if (handshake == SERVE_STEP_DONE &&
             (!serve_tls_h2(&c->stream, SERVE_BACKEND) || start_h2(c) > 0))
        serve_http_connected(c);
}
static void resolved(void *ctx, int error, const struct resolve_result *result)
{
    struct serve_http_conn *c =
        container_of((struct serve_stream *)ctx, struct serve_http_conn, stream);
    if (serve_stream_resolved(&c->stream, error, result))
        serve_http_error(c, 502);
}
void serve_proxy_dial(struct serve_http_conn *c, char *host)
{
    serve_http_enter(c, SERVE_HTTP_DIAL);
    if (c->backend.scheme != SERVE_BACKEND_HTTP && start_h2(c) <= 0)
        return;
    serve_stream_side(&c->stream, SERVE_BACKEND)->ready = connected;
    loop_timer_set(&c->stream.timer, SERVE_DIAL_MS);
    if (resolve_start(host, resolved, &c->stream))
        serve_http_error(c, 502);
}
