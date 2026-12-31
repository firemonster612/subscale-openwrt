/* The cert command's demo and its shared request for a PEM certificate and key. */
#ifndef SUBSCALE_CLI_CERT_H
#define SUBSCALE_CLI_CERT_H
#include <stdint.h>
struct lc_response;
/* The key starts at r->body and the returned pointer starts the leaf-first
 * certificate chain. A failure records the CLI error and returns NULL. */
const char *cli_cert_fetch(const char *name, int64_t min_validity, struct lc_response *r);
int cli_cert_demo(int argc, char **argv);
#endif
