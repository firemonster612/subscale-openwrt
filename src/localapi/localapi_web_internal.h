/* Bounded HTTP exchanges shared by the daemon web client's handlers. */
#ifndef SUBSCALE_LOCALAPI_WEB_INTERNAL_H
#define SUBSCALE_LOCALAPI_WEB_INTERNAL_H
#include "conn/conn.h"
#include "httpfile/web_assets.h"
#include "localapi/localapi_internal.h"
#include "proto/http1.h"
#include <stdint.h>

enum {
    WEB_PORT = 5252,
    WEB_CONNECTIONS = 4,
    WEB_HEADERS_MAX = 8192,
    WEB_BODY_MAX = 8192,
    WEB_REQUEST_TIMEOUT_MS = 15000,
    WEB_SESSION_ID_SIZE = sizeof "ts-web-" + 22,
};
#define WEB_SESSION_COOKIE "TS-Web-Session"

enum web_state {
    WEB_FREE,
    WEB_REQUEST,
    WEB_AUTH,
    WEB_PROXY_SEND,
    WEB_PROXY_READ,
    WEB_REPLY,
    WEB_ASSET,
};

struct web_conn {
    struct conn stream, upstream;
    struct loop_timer deadline;
    struct http1 parser;
    struct localapi_step_progress progress;
    union {
        struct web_asset_request request;
        struct web_asset_reply reply;
    } asset;
    size_t body_len, body_sent, out_len, out_sent;
    enum web_state state;
    struct netaddr peer;
    uint8_t headers_done, proxy_head, proxy_done, auth_action;
    char method[8], path[256], host[256], origin[320], fetch_site[64], cookie[WEB_SESSION_ID_SIZE];
    char type[96];
    char body[WEB_BODY_MAX];
    char out[2048];
};

void localapi_web_handle(struct web_conn *c);
void localapi_web_metric(const char *name);
struct conn *localapi_web_accept(const struct netaddr *peer);
void localapi_web_close(struct web_conn *c);
void localapi_web_stop(void);
void localapi_web_asset(struct web_conn *c);
void localapi_web_reply(struct web_conn *c, unsigned status, const char *type, const char *body,
                        size_t len);
void localapi_web_reply_error(struct web_conn *c, unsigned status, const char *message);
void localapi_web_redirect(struct web_conn *c, const char *host);
void localapi_web_reply_json(struct web_conn *c, const struct json_w *w, const char *cookie);
void localapi_web_reply_steps(struct web_conn *c, const struct localapi_steps *steps,
                              const void *cursor, size_t len);
size_t localapi_web_response_head(struct web_conn *c, unsigned status, const char *type,
                                  const char *cookie, const char *length);
void localapi_web_proxy(struct web_conn *c, const char *path);
void localapi_web_proxy_abort(struct web_conn *c);
void localapi_web_data(struct web_conn *c, const struct nm_node *peer);
void localapi_web_exit_nodes(struct web_conn *c);
void localapi_web_routes(struct web_conn *c, unsigned caps);
void localapi_web_prefs(struct web_conn *c, unsigned caps);

struct web_identity {
    const struct nm_node *node;
    const struct nm_user *user;
    const char *error;
    unsigned caps;
    int invalid_grants;
};
struct web_identity localapi_web_identity(struct web_conn *c);
int localapi_web_authorized(const struct web_conn *c, const struct web_identity *viewer);
void localapi_web_reply_auth_status(struct web_conn *c, const struct web_identity *viewer);
void localapi_web_auth(struct web_conn *c, const struct web_identity *viewer);
void localapi_web_session_new(struct web_conn *c, const struct web_identity *viewer);
void localapi_web_session_wait(struct web_conn *c, const struct web_identity *viewer);
void localapi_web_auth_cancel(struct web_conn *c);
void localapi_web_auth_clear(void);
void localapi_web_self_addresses(const struct netmap *map, const struct nm_node *peer,
                                 struct netaddr out[NETADDR_SLOTS]);
#endif
