/* Parse a kubeconfig hostname argument for the Go net/url oracle. */
#include "../support/probe_io.h"
#include "base/fmt.h"
#include "cli/cli_kube.h"
#include <stdint.h>

void probe_kubeconfig_input(const struct probe_req *r)
{
    char input[512], host[KUBE_URL_HOST_CAP];
    const char *scheme = "https://";
    const char *target = probe_text(r, "url", input, sizeof input)
        ? cli_kubeconfig_input(input, host, &scheme)
        : NULL;
    if (!target) {
        probe_err("invalid");
        return;
    }
    char out[sizeof host + sizeof "https://\n"];
    size_t n = fmt(out, sizeof out, "%s\n%s", scheme, target);
    probe_hex((const uint8_t *)out, n);
}
