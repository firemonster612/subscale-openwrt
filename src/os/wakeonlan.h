/* Render the result of sending WoL packets from the network monitor's IPv4 addresses. */
#ifndef SUBSCALE_WAKEONLAN_H
#define SUBSCALE_WAKEONLAN_H
#include <stddef.h>
struct json_w;
enum {
    WAKEONLAN_MAC_TEXT = 60
};

enum wakeonlan_status {
    WAKEONLAN_OK,
    WAKEONLAN_BAD_MAC,
    WAKEONLAN_NO_INTERFACES
};
/* Render SentTo and Errors. Validate every MAC before sending anything. */
enum wakeonlan_status wakeonlan_one(struct json_w *w, const char *mac);
enum wakeonlan_status wakeonlan_form(struct json_w *w, const char *body, size_t len,
                                     const char *query);
#endif
