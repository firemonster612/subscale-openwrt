/* One login or readonly request, read from HTTP or a CGI environment. */
#ifndef SUBSCALE_CLI_WEB_H
#define SUBSCALE_CLI_WEB_H
#include "base/netaddr.h"
#include "httpfile/web_assets.h"
#include "proto/http1.h"
#include <stddef.h>
#include <stdint.h>

enum {
    CLI_WEB_TIMEOUT_SECONDS = 15,
    CLI_WEB_BODY_MAX = 8192,
    CLI_WEB_TARGET_MAX = 1024
};

enum cli_web_distro {
    WEB_DISTRO_OTHER,
    WEB_DISTRO_SYNOLOGY,
    WEB_DISTRO_QNAP,
    WEB_DISTRO_UNRAID
};
enum cli_web_distro cli_web_distro(void);

struct cli_web_io;
struct ssl_ctx_st;
struct cli_web_server {
    const char *prefix, *origin;
    struct ssl_ctx_st *tls;
    int cgi, readonly;
};
struct cli_web_request {
    const struct cli_web_server *server;
    struct cli_web_io *io;
    const struct http1 *parser;
    struct netaddr peer;
    struct web_asset_request asset;
    size_t body_len;
    char method[16], target[CLI_WEB_TARGET_MAX], host[256], origin[320], fetch_site[64];
    char body[CLI_WEB_BODY_MAX];
    unsigned minor, headers_done, expect, reject;
};

void cli_web_connection(int fd, void *ctx);
void cli_web_cgi(const struct cli_web_server *server);
void cli_web_api(struct cli_web_request *r, const char *path);
void cli_web_auth(struct cli_web_request *r, const char *session);
void cli_web_up(struct cli_web_request *r);
void cli_web_data(struct cli_web_request *r);
void cli_web_metric(const char *name);
void cli_web_log(const char *message);
void cli_web_reply(struct cli_web_request *r, unsigned status, const char *type, const char *data,
                   size_t len);
void cli_web_error(struct cli_web_request *r, unsigned status, const char *error);
#endif
