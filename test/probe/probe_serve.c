/* ServeConfig canonical JSON and ETag oracle adapter. */
#include "probe.h"
#include "serveconfig/serve_config.h"
#include <string.h>
void probe_serve_config(const struct probe_req *r)
{
    size_t len;
    const uint8_t *text = probe_field(r, "hex", &len);
    struct serve_config config;
    if (!text || serve_config_parse(&config, (const char *)text, len)) {
        probe_err("invalid");
        return;
    }
    char output[SERVE_JSON_MAX + 66];
    memcpy(output, config.json, config.len);
    output[config.len] = '\n';
    serve_config_etag(serve_config_view(&config), output + config.len + 1);
    probe_hex((const uint8_t *)output, config.len + 65);
}
