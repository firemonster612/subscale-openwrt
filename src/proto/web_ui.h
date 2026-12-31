/* The CLI and daemon web clients use the same capability grants. */
#ifndef SUBSCALE_WEB_UI_H
#define SUBSCALE_WEB_UI_H
#include <stddef.h>

#define WEB_UI_CAP "tailscale.com/cap/webui"

struct json_w;
enum web_capability {
    WEB_CAP_ALL = 1,
    WEB_CAP_ACCOUNT = 2,
    WEB_CAP_EXIT_NODES = 4,
    WEB_CAP_SSH = 8,
    WEB_CAP_SUBNETS = 16,
};

/* Decode the JSON array of grant rules. Returns -1 for malformed grants. */
int web_ui_caps_parse(const char *grants, size_t len, unsigned *caps);
void web_ui_caps_write(struct json_w *w, unsigned caps);
void web_ui_features_write(struct json_w *w);
#endif
