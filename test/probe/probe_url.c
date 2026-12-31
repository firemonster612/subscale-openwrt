/* Resolve HTTP URL references for the Go net/url oracle. */
#include "base/url.h"
#include "probe.h"
#include <stdint.h>
#include <string.h>

void probe_url_resolve(const struct probe_req *r)
{
    char base[512], ref[512], out[1024];
    if (!probe_text(r, "url", base, sizeof base) || !probe_text(r, "hex", ref, sizeof ref) ||
        url_resolve(out, sizeof out, base, ref))
        probe_err("invalid");
    else
        probe_hex((const uint8_t *)out, strlen(out));
}
