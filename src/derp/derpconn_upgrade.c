/* The DERP HTTP upgrade, including rejected responses and certificate-based fast start. */
#include "base/feature.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/key.h"
#include "derp/derpconn.h"
#include "derp/derpconn_internal.h"
#include "proto/derp.h"
#include "proto/http1.h"
#include "proto/tls.h"
#include <errno.h>
#include <openssl/prov_ssl.h>
#include <stdint.h>
#include <string.h>

enum {
    DERP_HTTP_REJECTED = -44
};

const struct derpconn_http *derpconn_upgrade_error(const struct derpconn *c)
{
    return derpconn_error_code(c->error) == DERP_HTTP_REJECTED ? &c->http : NULL;
}

struct derpconn_error derpconn_upgrade_eof_error(const struct derpconn *c)
{
    if (UTS_HAS_DEBUG && c->cb.probe) {
        if (c->state == DERPCONN_FRAMES)
            return derpconn_error_protocol(DERPCONN_GREETING_EOF);
        if (c->state == DERPCONN_UPGRADE)
            return derpconn_error_protocol(DERPCONN_UPGRADE_EOF);
    }
    return derpconn_error_system(ECONNRESET);
}

static void http_status(void *ctx, const char *status)
{
    struct derpconn_http *http = ctx;
    fmt_copy(http->status, sizeof http->status, status);
}

static int http_rejected(void *ctx)
{
    struct derpconn_http *http = ctx;
    http->rejected = 1;
    return 0;
}

static int http_error_body(void *ctx, const uint8_t *s, size_t n)
{
    struct derpconn_http *http = ctx;
    size_t left = sizeof http->body - http->body_len;
    if (n > left)
        n = left;
    memcpy(http->body + http->body_len, s, n);
    http->body_len += n;
    return http->body_len == sizeof http->body;
}

int derpconn_upgrade_feed(struct derpconn *c, const uint8_t *p, size_t n, size_t *used)
{
    int rc = http1_feed(&c->http.parser, p, n, used);
    if (rc == HTTP1_DONE || rc == HTTP1_ERROR) {
        c->error = derpconn_error_protocol(c->http.rejected ? DERP_HTTP_REJECTED : DERP_PROTOCOL);
        return -1;
    }
    return rc;
}

/* parseMetaCert: under TLS 1.3, a peer certificate named "derpkey" and the server's key in
 * hex, with a serial (its protocol version) of 1 to 255, saves the upgrade's round trip. */
static int meta_key(const struct derpconn *c, struct node_public *key)
{
    static const char prefix[] = "derpkey";
    enum {
        HEX_KEY = 2 * sizeof key->b,
        PREFIX = sizeof prefix - 1
    };
    char cn[80];
    long serial;
    if (c->node.plain_http || tls_version(&c->tls) < TLS1_3_VERSION)
        return -1;
    for (int i = 0; !tls_peer_cert(&c->tls, i, cn, sizeof cn, &serial); i++)
        if (strlen(cn) == PREFIX + HEX_KEY && !strncmp(cn, prefix, PREFIX) &&
            !hex_decode(key->b, cn + PREFIX, HEX_KEY) && serial > 0 && serial < 256)
            return 0;
    return -1;
}
int derpconn_upgrade(struct derpconn *c)
{
    char host[300], request[768];
    struct node_public key;
    int fast = !meta_key(c, &key);
    enum {
        HTTP_PORT = 80, /* the scheme defaults a Host header leaves out */
        HTTPS_PORT = 443
    };
    uint16_t default_port = c->node.plain_http ? HTTP_PORT : HTTPS_PORT;
    if (c->node.port && c->node.port != default_port)
        fmt(host, sizeof host, strchr(c->node.hostname, ':') ? "[%s]:%u" : "%s:%u",
            c->node.hostname, c->node.port);
    else
        fmt(host, sizeof host, strchr(c->node.hostname, ':') ? "[%s]" : "%s", c->node.hostname);
    /* Go's Request.Write adds its default User-Agent, but no Content-Length
     * for this empty GET. http1_request always adds a length, so write the head. */
    size_t n =
        fmt(request, sizeof request,
            "GET /derp HTTP/1.1\r\nHost: %s\r\nUser-Agent: "
            "Go-http-client/1.1\r\nConnection: Upgrade\r\n%s%s%s%sUpgrade: DERP\r\n\r\n",
            host, fast ? "Derp-Fast-Start: 1\r\n" : "", c->node.ideal_node ? "Ideal-Node: " : "",
            c->node.ideal_node ? c->node.ideal_node : "", c->node.ideal_node ? "\r\n" : "");
    if (n >= sizeof request) {
        c->error = derpconn_error_system(EMSGSIZE);
        return -1;
    }
    c->http.rejected = 0;
    if (UTS_HAS_DEBUG && c->cb.probe) {
        c->http.body_len = 0;
        http1_init(&c->http.parser, NULL, http_error_body, &c->http);
        c->http.parser.status_line = http_status;
        c->http.parser.headers_done = http_rejected;
    } else
        http1_init(&c->http.parser, NULL, NULL, NULL);
    derpconn_enter(c, DERPCONN_UPGRADE);
    int rc = derpconn_stream_write(c, (const uint8_t *)request, n);
    if (rc || !fast)
        return rc;
    /* The server sends no HTTP response: speak DERP at once, ClientInfo first. */
    rc = derp_start(&c->derp, &key);
    derpconn_enter(c, DERPCONN_FRAMES);
    return rc;
}
