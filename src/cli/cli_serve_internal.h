/* Private state and JSON edits for the serve and funnel commands. */
#ifndef SUBSCALE_CLI_SERVE_INTERNAL_H
#define SUBSCALE_CLI_SERVE_INTERNAL_H
#include "base/netaddr.h"
#include "serveconfig/serve_config.h"
#include <stdbool.h>
#include <stddef.h>

enum cli_serve_type {
    CLI_SERVE_HTTPS,
    CLI_SERVE_HTTP,
    CLI_SERVE_TCP,
    CLI_SERVE_TLS,
    CLI_SERVE_TUN
};
static inline int cli_serve_is_web(enum cli_serve_type type)
{
    return type == CLI_SERVE_HTTPS || type == CLI_SERVE_HTTP;
}
/* Tailscale's two ways to share a local service: within the tailnet, or on the internet. Each
 * is a command and a feature the tailnet enables. */
enum cli_serve_product {
    CLI_PRODUCT_SERVE,
    CLI_PRODUCT_FUNNEL
};
enum {
    CLI_SERVE_VIP_ADDRS = 16
};
static inline const char *cli_serve_product_name(enum cli_serve_product product)
{
    return product == CLI_PRODUCT_FUNNEL ? "funnel" : "serve";
}
struct cli_serve {
    struct serve_config config;
    char etag[65], host[SERVE_KEY_MAX], service[128], mount[SERVE_KEY_MAX], session[32];
    char port[6];
    enum cli_serve_type type;
    unsigned proxy_protocol;
    enum cli_serve_product product; /* the command that runs */
    int bg, off, mount_set, yes;
    struct netaddr vip_ips[CLI_SERVE_VIP_ADDRS];
    unsigned vip_count;
    bool vip_approved;
};
/* Load/save preserve the GET's ETag; reset and set-raw pass an empty ETag. */
int cli_serve_load(struct cli_serve *s);
int cli_serve_save(const struct cli_serve *s);
/* Replace a JSON value at a NULL-terminated member path. NULL deletes it. */
int cli_serve_replace(struct serve_config *c, const char *const *path, const char *value);
struct json_w;
int cli_serve_edit(struct cli_serve *s, const char *target, const struct json_w *caps);
int cli_serve_target(char out[SERVE_STRING_MAX + 1], const char *target, enum cli_serve_type type);
struct cli_status;
void cli_serve_service_host(char out[SERVE_KEY_MAX], const char *service, const char *suffix);
void cli_serve_host(char out[SERVE_KEY_MAX], const struct cli_status *st, const char *service);
int cli_serve_mount(char out[SERVE_KEY_MAX], const char *path);
int cli_serve_legacy(int argc, char **argv, enum cli_serve_product product);
/* Checks --service and writes --accept-app-caps into out; 0, or CLI_EXIT_USAGE once a bad
 * value and the usage are printed. */
int cli_serve_flags(struct json_w *out);
/* serviceNameFlag's Set for --service's value: 0 for an empty or valid name, or
 * CLI_EXIT_USAGE once the flag error and the usage are printed. */
int cli_serve_service_flag(const char *name);
int cli_serve_remote(const char *target);
const char *cli_serve_type_name(enum cli_serve_type type);
/* Makes sure the tailnet has product's feature, enabling it when it can. *instructed is set
 * when enablement printed instructions instead and the command should exit 0. 0, or
 * cli_fail's 1. */
int cli_serve_feature(enum cli_serve_product product, bool *instructed);
int cli_serve_message(const struct cli_serve *s);
struct cli_json_view;
void cli_serve_approval(struct cli_serve *s, struct cli_json_view self);
#endif
