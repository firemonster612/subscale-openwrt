/* Tailscale Services in serve: a service's name, the AdvertiseServices pref edit, and the
 * services configuration file that get-config writes and set-config applies. */
#ifndef SUBSCALE_CLI_SERVE_SERVICES_H
#define SUBSCALE_CLI_SERVE_SERVICES_H
#include <stddef.h>
struct cli_serve;
struct json_w;

/* Build and send the AdvertiseServices field of a MaskedPrefs edit: begin opens the list in
 * body, the caller adds names, and patch closes and sends it. */
void cli_serve_advertise_begin(struct json_w *w, char *body, size_t cap);
int cli_serve_advertise_patch(struct json_w *w);
/* Whether a service joins AdvertiseServices or leaves it. */
enum cli_service_advertising {
    CLI_SERVICE_ADVERTISE,
    CLI_SERVICE_DROP
};
int cli_serve_services_pref(const char *name, enum cli_service_advertising change);
/* serve set-config and get-config for one service, s->service, or for all of them (--all)
 * when s->service is empty. */
int cli_serve_apply_service_file(struct cli_serve *s, const char *file);
int cli_serve_export_services(const struct cli_serve *s);
#endif
