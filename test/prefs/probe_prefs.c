/* Round-trip saved Prefs and the LocalAPI's MaskedPrefs edits. */
#include "../support/probe_io.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_write.h"

static void prefs_json(const struct probe_req *r, int masked)
{
    size_t len;
    const uint8_t *input = probe_field(r, "hex", &len);
    struct ipn_prefs prefs;
    uint8_t mask[IPF_COUNT] = {0};
    uint8_t *marks = masked ? mask : NULL;
    if (masked)
        ipn_prefs_clear(&prefs, IPN_ROUTES_INPUT);
    else
        ipn_prefs_default(&prefs, IPN_ROUTES_INPUT);
    if (!input || ipn_prefs_parse(&prefs, marks, (const char *)input, len)) {
        probe_err("invalid");
        return;
    }
    static char output[IPN_PREFS_JSON];
    struct json_w w;
    json_w_init(&w, output, sizeof output);
    ipn_prefs_write(&w, &prefs, IPN_PREFS_RAW, marks);
    if (w.overflow)
        probe_err("invalid");
    else
        probe_hex((const uint8_t *)output, w.len);
}

void probe_prefs_json(const struct probe_req *r)
{
    prefs_json(r, 0);
}

void probe_masked_prefs_json(const struct probe_req *r)
{
    prefs_json(r, 1);
}
