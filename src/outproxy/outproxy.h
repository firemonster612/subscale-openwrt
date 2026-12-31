/* Resolve the process HTTP proxy and drive its optional TLS and CONNECT layers. */
#ifndef SUBSCALE_OUTPROXY_H
#define SUBSCALE_OUTPROXY_H
#include "base/byte_sink.h"
#include <stddef.h>
#include <stdint.h>

enum outproxy_scheme {
    OUTPROXY_HTTP,
    OUTPROXY_HTTPS,
    OUTPROXY_DERP
};

struct outproxy {
    const char *host;
    const char *auth;
    uint16_t port;
    uint8_t https;
};
struct outproxy_stream;
struct netaddr;
struct outproxy_io {
    byte_sink_fn *write;
    byte_sink_fn *read;
};

#ifndef UTS_OMIT_USEPROXY
/* NULL result means direct. A non-NULL error prevents the dial. */
const char *outproxy_select(const char *host, uint16_t port, enum outproxy_scheme scheme,
                            const struct outproxy **result);
/* Avoid a proxy set to the daemon's own listening address. */
void outproxy_set_self(const struct netaddr *addr);
/* Writes an already encoded origin-form HTTP request head as a forward-proxy head. */
int outproxy_forward(const struct outproxy *proxy, const char *host, const uint8_t *head,
                     size_t len, byte_sink_fn *write, void *ctx);
/* Connect setup on an already connected nonblocking socket. A NULL target forwards
 * HTTP without CONNECT. Callers own the transport, timers and shutdown. */
int outproxy_open(struct outproxy_stream **stream, const struct outproxy *proxy, const char *target,
                  uint16_t port, const struct outproxy_io *io, void *ctx);
int outproxy_ready(const struct outproxy_stream *s);
int outproxy_feed(struct outproxy_stream *s, const uint8_t *p, size_t n);
int outproxy_write(struct outproxy_stream *s, const uint8_t *p, size_t n);
const char *outproxy_error(const struct outproxy_stream *s);
void outproxy_close(struct outproxy_stream **s);
#else
static inline const char *outproxy_select(const char *host, uint16_t port,
                                          enum outproxy_scheme scheme,
                                          const struct outproxy **result)
{
    (void)host;
    (void)port;
    (void)scheme;
    *result = NULL;
    return NULL;
}
static inline void outproxy_set_self(const struct netaddr *addr)
{
    (void)addr;
}
static inline int outproxy_forward(const struct outproxy *proxy, const char *host,
                                   const uint8_t *head, size_t len, byte_sink_fn *write, void *ctx)
{
    (void)proxy;
    (void)host;
    return write(ctx, head, len);
}
static inline int outproxy_open(struct outproxy_stream **stream, const struct outproxy *proxy,
                                const char *target, uint16_t port, const struct outproxy_io *io,
                                void *ctx)
{
    (void)stream;
    (void)proxy;
    (void)target;
    (void)port;
    (void)io;
    (void)ctx;
    return -1;
}
static inline int outproxy_ready(const struct outproxy_stream *s)
{
    (void)s;
    return 1;
}
static inline int outproxy_feed(struct outproxy_stream *s, const uint8_t *p, size_t n)
{
    (void)s;
    (void)p;
    (void)n;
    return -1;
}
static inline int outproxy_write(struct outproxy_stream *s, const uint8_t *p, size_t n)
{
    (void)s;
    (void)p;
    (void)n;
    return -1;
}
static inline const char *outproxy_error(const struct outproxy_stream *s)
{
    (void)s;
    return NULL;
}
static inline void outproxy_close(struct outproxy_stream **s)
{
    (void)s;
}
#endif
#endif
