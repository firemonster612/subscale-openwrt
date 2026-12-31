/* Configure kubectl for a tailnet auth proxy. */
#ifndef SUBSCALE_CLI_KUBE_H
#define SUBSCALE_CLI_KUBE_H
#include "base/dnsmsg.h"
#include <stddef.h>
#include <stdint.h>

#ifndef UTS_OMIT_KUBE
enum {
    KUBE_DNS_NAME_CAP = DNSMSG_NAME_MAX + 2,
    KUBE_URL_HOST_CAP = 3 * KUBE_DNS_NAME_CAP
};

/* Borrow input unless its HTTP(S) authority is decoded into host. NULL records a parse error. */
const char *cli_kubeconfig_input(const char *arg, char host[KUBE_URL_HOST_CAP],
                                 const char **scheme);
int cli_kubeconfig(int argc, char **argv);
int cli_kubeconfig_write(const char *name, const char *server);

/* Return the new YAML's length, zero for invalid input, or SIZE_MAX for oversize output. */
size_t cli_kubeconfig_merge(const char *input, size_t length, const char *name, const char *server,
                            char *output, size_t capacity);
#endif
#endif
