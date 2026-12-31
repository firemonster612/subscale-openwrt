/* The authenticated PeerAPI Wake-on-LAN form. */
#define _DEFAULT_SOURCE
#include "base/url.h"
#include "metrics/metrics.h"
#include "os/wakeonlan.h"
#include "peerapi/peerapi_internal.h"
#include "proto/json_write.h"
#include <string.h>
#include <sys/mman.h>

void peerapi_wol_header(struct peerapi_conn *c, const char *name, const char *value)
{
    if (peerapi_is_wol(c) && !strcmp(name, "content-type"))
        c->form = url_form_type(value);
}

static int form_mac(const struct peerapi_conn *c, char mac[WAKEONLAN_MAC_TEXT])
{
    int found =
        c->form ? url_form_value((const char *)c->buf, c->used, "mac", mac, WAKEONLAN_MAC_TEXT) : 0;
    if (!found)
        found = url_form_value(c->query, strlen(c->query), "mac", mac, WAKEONLAN_MAC_TEXT);
    return found;
}

void peerapi_wol(struct peerapi_conn *c)
{
    metric_inc(PEERAPI_WOL);
    c->reply_date = 1;
    if (!peerapi_wol_allowed(c)) {
        peerapi_error(c, 403, "no WoL access");
        return;
    }
    if (strcmp(c->method, "POST") != 0) {
        peerapi_error(c, 405, "bad method");
        return;
    }
    char mac[WAKEONLAN_MAC_TEXT];
    int found = form_mac(c, mac);
    if (!found || (found > 0 && !*mac)) {
        peerapi_error(c, 400, "missing 'mac' param");
        return;
    }
    const size_t cap = 8192; /* Up to 64 interface names or socket errors. */
    char *result = mmap(NULL, cap, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (result == MAP_FAILED) {
        peerapi_error(c, 500, "WoL response too large");
        return;
    }
    struct json_w w;
    json_w_init(&w, result, cap - 1);
    enum wakeonlan_status status = found < 0 ? WAKEONLAN_BAD_MAC : wakeonlan_one(&w, mac);
    if (status != WAKEONLAN_OK || w.overflow) {
        munmap(result, cap);
        if (status == WAKEONLAN_BAD_MAC)
            peerapi_error(c, 400, "bad 'mac' param");
        else
            peerapi_error(c, 500,
                          w.overflow ? "WoL response too large" : "failed to get interfaces state");
        return;
    }
    result[w.len++] = '\n';
    peerapi_reply_owned(c, "application/json", (struct peerapi_mapping){result, cap}, w.len);
}
