/* Select SNI certificates through S6's cancellable on-demand ACME store. */
#include "acme/acme.h"
#include "acme/acme_pair.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "conn/conn.h"
#include "netmap/netmap.h"
#include "proto/tls.h"
#include "serve/serve_internal.h"
#include "serve/serve_tls_internal.h"
#include "serveconfig/serve_config.h"
#include <openssl/ssl.h>
#include <openssl/tls1.h>
#include <openssl/types.h>
#include <stddef.h>
#include <string.h>

static void obtained(void *ctx, const struct acme_result *r)
{
    struct serve_tls *t = ctx;
    const struct acme_pair *pair = r->pair;
    t->cert = pair && tls_use_pem(t->ssl, pair->cert, pair->cert_len, pair->key, pair->key_len)
        ? SERVE_CERT_READY
        : SERVE_CERT_FAILED;
    conn_wake(t->transport);
}
static void expired(struct loop_timer *timer)
{
    struct serve_tls *t = container_of(timer, struct serve_tls, timer);
    acme_cancel(t);
    t->cert = SERVE_CERT_FAILED;
    conn_wake(t->transport);
}
static int web_configured(const struct serve_tls *t, const struct netmap *map,
                          struct serve_view config, const char *name)
{
    if (t->service && *t->service)
        return serve_vip_web(config, map, t->service, t->port).json != NULL;
    char key[SERVE_KEY_MAX];
    return fmt(key, sizeof key, "%s:%u", name, t->port) < sizeof key &&
        serve_config_web(config, key).json;
}
int serve_tls_certificate(SSL *ssl, void *arg)
{
    (void)arg;
    struct serve_tls *t = SSL_get_app_data(ssl);
    X509 *challenge;
    EVP_PKEY *key;
    if (t->cert == SERVE_CERT_NONE && t->acme_offered &&
        acme_alpn_cert(SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name), &challenge, &key))
        return SSL_use_certificate(ssl, challenge) && SSL_use_PrivateKey(ssl, key);
    if (t->cert == SERVE_CERT_NONE) {
        struct serve_view config;
        const struct netmap *map = serve_current(&config);
        if (!map)
            return 0;
        if (t->http) {
            const char *name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
            if (!name || !*name || strlen(name) >= sizeof t->name ||
                !web_configured(t, map, config, name))
                return 0;
            memcpy(t->name, name, strlen(name) + 1);
        }
        t->cert = SERVE_CERT_PENDING;
        t->timer.cb = expired;
        loop_timer_set(&t->timer, SERVE_TLS_HANDSHAKE_MS);
        const struct acme_request req = {map, config, t->name, 0};
        acme_get(&req, obtained, t);
    }
    /* OpenSSL's certificate callback: 1 to go on, 0 to fail, -1 to pause the handshake. */
    if (t->cert == SERVE_CERT_READY)
        return 1;
    if (t->cert == SERVE_CERT_FAILED)
        return 0;
    return -1;
}
