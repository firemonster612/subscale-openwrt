/* One asynchronous HTTP/1.1 ACME exchange over the daemon's resolver and TLS loop. */
#ifndef SUBSCALE_ACME_HTTP_H
#define SUBSCALE_ACME_HTTP_H
#include "acme/acme_order.h"
typedef void acme_http_cb(void *ctx, const struct acme_response *response);
/* One live exchange. Action storage stays borrowed until callback or cancel.
 * Completion runs outside HTTP/TLS dispatch and borrows response bytes. */
int acme_http_start(const struct acme_action *a, acme_http_cb *cb, void *ctx);
void acme_http_cancel(void);
size_t acme_http_size(void);
#endif
