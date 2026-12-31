/* The admin check before a serve config that serves a path or a Unix socket. */
#define _GNU_SOURCE
#include "base/feature.h"
#include "base/loop.h"
#include "localapi/localapi_internal.h"
#include "localapi/localapi_serve_internal.h"
#include "localapi/localapi_sudo.h"
#include <stddef.h>

static const char denied[] = "must be root, or be an operator and able to run 'sudo tailscale' to "
                             "serve a path or Unix socket";
static void auth_cancel(void *ctx)
{
    localapi_sudo_stop(&serve_request_of(ctx)->sudo);
}
static void authorized(struct localapi_sudo *sudo, int allowed)
{
    struct serve_request *s = container_of(sudo, struct serve_request, sudo);
    if (allowed)
        s->done(s->request);
    else
        localapi_reply_error(s->request, 401, denied);
}
void localapi_serve_authorize(struct localapi_req *r, void (*done)(struct localapi_req *))
{
    if (localapi_is_remote(r)) {
        localapi_reply_error(r, 401, denied);
        return;
    }
    if (!UTS_HAS_UNIXSOCKETIDENTITY || !localapi_uid(r)) {
        done(r);
        return;
    }
    char username[256];
    struct serve_request *s = serve_request_of(r);
    if (localapi_user_name(localapi_uid(r), username) ||
        localapi_sudo_start(&s->sudo, username, authorized)) {
        localapi_reply_error(r, 401, denied);
        return;
    }
    s->request = r;
    s->done = done;
    localapi_defer_with_body(r, auth_cancel); /* done parses the body again */
}
