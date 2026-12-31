/* Decode and answer PeerAPI transit IP registration requests. */
#include "peerapi/peerapi_conn25.h"
#include "conn25/conn25.h"
#include "peerapi/peerapi_internal.h"
#include "proto/json_write.h"
#include <string.h>

void peerapi_conn25_register(struct peerapi_conn *c)
{
    if (!conn25_configured()) {
        peerapi_error(c, 503, "conn25 not configured");
        return;
    }
    if (strcmp(c->method, "POST") != 0) {
        peerapi_error(c, 405, "Method should be POST");
        return;
    }
    char response[CONN25_REPLY_MAX];
    struct json_w w;
    json_w_init(&w, response, sizeof response);
    if (conn25_register(&w, peerapi_current_map(), &c->remote, (const char *)c->buf, c->used)) {
        peerapi_error(c, 400, "Error decoding JSON");
        return;
    }
    if (w.overflow) {
        peerapi_error(c, 500, "Error encoding JSON");
        return;
    }
    peerapi_reply(c, 200, "text/plain; charset=utf-8", response, w.len);
}
