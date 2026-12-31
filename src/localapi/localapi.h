/* LocalAPI: HTTP/1.1 over the daemon's unix socket, after ipn/localapi.
 * One instance per daemon; it reads and drives ipn and streams the IPN bus. */
#ifndef SUBSCALE_LOCALAPI_H
#define SUBSCALE_LOCALAPI_H
#include "ipn/ipn.h"
#include <stddef.h>
#include <stdint.h>

/* Listens on path and serves from the event loop. Returns 0 or -1 with errno. */
int localapi_listen(const char *path);
/* Closes the listener and every connection, and removes the socket file. */
void localapi_close(void);
#ifndef UTS_OMIT_WEBCLIENT
/* Install the daemon web client on Quad100 before starting the backend. */
void localapi_web_init(const char *socket);
int localapi_web_reconfig(const struct netmap *map, const struct ipn_prefs *prefs);
#else
static inline void localapi_web_init(const char *socket)
{
    (void)socket;
}
#endif
/* Sends one notification to every watch-ipn-bus client; the daemon passes
 * this to ipn as its notify callback. */
void localapi_notify(const struct ipn_notify *n);
#ifndef UTS_OMIT_TAILDROP
void localapi_file_notify_received(void);
void localapi_taildrop_profile(const struct ipn_prefs *prefs);
#endif
/* c2n: serves the HTTP/1.1 request control sent in a PingRequest, overwriting
 * request. Returns the encoded response, valid until release or the next call, or empty
 * when the request does not parse and control gets no reply. */
enum {
    LOCALAPI_C2N_BODY_MAX = 16 * 1024
};
struct ipn_c2n_reply localapi_c2n_handle(uint8_t *request, size_t n, const char *url);
static inline struct ipn_c2n_reply localapi_c2n(uint8_t *request, size_t n)
{
    return localapi_c2n_handle(request, n, NULL);
}
void localapi_c2n_release(void);
#endif
