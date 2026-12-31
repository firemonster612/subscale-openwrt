/* The HTTP/2 connection and its HTTP/1.1 exchange interface. */
#ifndef SUBSCALE_SERVE_H2_H
#define SUBSCALE_SERVE_H2_H
#include "serve/serve_internal.h"
#include <stddef.h>
#include <sys/types.h>

struct serve_http_conn;
struct serve_h2;
int serve_h2_open(struct serve_http_conn *front);
void serve_h2_close(struct serve_h2 *h);
enum serve_step serve_h2_run(struct serve_h2 *h);
struct serve_http_conn *serve_h2_front(struct serve_http_conn *c);
ssize_t serve_h2_read(struct serve_http_conn *c, void *data, size_t cap);
ssize_t serve_h2_write(struct serve_http_conn *c, const void *data, size_t len);
ssize_t serve_h2_write_head(struct serve_http_conn *c, char *data, size_t len);
void serve_h2_finish(struct serve_http_conn *c, size_t trailers);
void serve_h2_detach(struct serve_http_conn *c);
int serve_h2_response_trailer(void *ctx, const char *name, const char *value);
/* Attach to HTTP/2, returning 1 if TLS still needs to negotiate, or -1 on failure. */
int serve_h2_backend_open(struct serve_http_conn *c);
int serve_h2_backend_can_retry(const struct serve_http_conn *c);
void serve_h2_backend_close(struct serve_http_conn *c);
void serve_h2_backend_close_all(void);
enum serve_step serve_h2_backend_run(struct serve_http_conn *c);
#endif
