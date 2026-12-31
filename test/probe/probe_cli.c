/* The CLI's name and path rules against Go: dnsname.ValidHostname, ServiceName.Validate and
 * filepath.Clean. A check replies with its error text, empty when the name is valid. */
#include "base/path.h"
#include "cli/cli.h"
#include "cli/cli_dns_name.h"
#include "probe.h"
#include <string.h>

static void name_check(const struct probe_req *r, int (*check)(const char *))
{
    char text[1025];
    if (!probe_text(r, "hex", text, sizeof text)) {
        probe_err("invalid");
        return;
    }
    cli_clear_error();
    const char *error = check(text) ? cli_error_text() : "";
    probe_hex((const uint8_t *)error, strlen(error));
}
void probe_dns_hostname(const struct probe_req *r)
{
    name_check(r, cli_dns_hostname_valid);
}
void probe_service_name(const struct probe_req *r)
{
    name_check(r, cli_service_name_valid);
}
void probe_path_clean(const struct probe_req *r)
{
    char path[1025];
    if (!probe_text(r, "hex", path, sizeof path)) {
        probe_err("invalid");
        return;
    }
    path_clean(path);
    probe_hex((const uint8_t *)path, strlen(path));
}
