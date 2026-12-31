/* client/local EditPrefs: PATCH /localapi/v0/prefs with a MaskedPrefs body. */
#include "cli/cli_prefs_edit.h"
#include "cli/cli.h"
#include "cli/cli_http.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_write.h"
#include <stdint.h>

int cli_prefs_edit_body(struct json_w *w, const struct ipn_prefs *p, const uint8_t *mask)
{
    enum {
        MASK_KEYS_MAX = IPF_COUNT * (sizeof ",\"RelayServerStaticEndpointsSet\":true" - 1),
        /* CLI text may expand from one byte to six (\u00xx) per input byte. */
        PREFS_ESCAPE_EXTRA = 5 *
            (sizeof p->control_url + sizeof p->hostname + sizeof p->auto_exit_node +
             sizeof p->operator_user + sizeof p->profile_name),
        MASKED_PREFS_REQUEST_MAX = IPN_PREFS_JSON + MASK_KEYS_MAX + PREFS_ESCAPE_EXTRA
    };
    static char body[MASKED_PREFS_REQUEST_MAX];
    json_w_init(w, body, sizeof body);
    ipn_prefs_write(w, p, IPN_PREFS_RAW, mask);
    return w->overflow ? cli_fail("preferences JSON is too large") : 0;
}

int cli_prefs_edit(const struct ipn_prefs *p, const uint8_t *mask)
{
    struct json_w w;
    struct lc_response r;
    if (cli_prefs_edit_body(&w, p, mask))
        return 1;
    const struct lc_request q = {
        .method = "PATCH", .path = "/localapi/v0/prefs", .body = w.buf, .length = (int64_t)w.len};
    return lc_expect(&q, 200, &r);
}

/* MaskedPrefs{WantRunningSet: true} over zero Prefs. */
static int edit_want_running(uint8_t want)
{
    struct ipn_prefs p = {0};
    ipn_prefs_mask mask = {0};
    p.want_running = want;
    mask[IPF_WANT_RUNNING] = 1;
    return cli_prefs_edit(&p, mask);
}
int cli_prefs_edit_running(void)
{
    return edit_want_running(1);
}
int cli_prefs_edit_stopped(void)
{
    return edit_want_running(0);
}
