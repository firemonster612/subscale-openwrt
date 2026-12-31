/* Bounded blocking HTTP requests with verified HTTPS. */
#ifndef SUBSCALE_CLI_HTTPS_H
#define SUBSCALE_CLI_HTTPS_H
#include <stddef.h>
struct lc_response;
struct http1_header;

struct cli_remote_request {
    const char *method, *url, *description;
    const struct http1_header *headers;
    const char *body;
    size_t count, length;
    int timeout_ms, total_timeout_ms;
    const char *response_header; /* an optional, lowercase name to collect */
};
/* Headers and body each borrow storage until the next request or clear. */
struct cli_remote_response {
    const char *body, *content_type, *header;
    size_t len;
    unsigned status;
};
int cli_remote_request(const struct cli_remote_request *q, struct cli_remote_response *r);
/* Release a borrowed response as soon as its credentials have been consumed. */
void cli_remote_response_clear(void);
/* GET a validated host/path over HTTPS. Response borrows at most 64 KiB until
 * the next call. description supplies the context in a returned CLI error. */
int cli_https(const char *host, const char *path, const char *description,
              struct lc_response *response);
/* The newest version on a release track, from the Linux package manifest. */
int cli_upstream_version(const char *track, char version[128]);
#endif
