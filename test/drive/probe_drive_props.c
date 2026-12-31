/* Compare streamed property request decoding with the WebDAV fork. */
#include "../support/probe_io.h"
#include "base/bytes.h"
#include "drive/drive_prop_xml.h"
#include "drive/drive_xml_in.h"
#include <string.h>

static size_t put_text(uint8_t *out, const char *text)
{
    size_t len = strlen(text);
    put_be16(out, (uint16_t)len);
    memcpy(out + 2, text, len);
    return len + 2;
}

static void probe_properties(const struct probe_req *r, enum drive_prop_kind kind)
{
    static struct drive_prop_xml p;
    static uint8_t out[1 + DRIVE_PROP_NAMES_CAP + 2 * DRIVE_PROP_COUNT_MAX];
    size_t len;
    const uint8_t *body = probe_field(r, "hex", &len);
    if (!body || drive_prop_xml_begin(&p, kind)) {
        probe_err("invalid");
        return;
    }
    int rc = 0;
    for (size_t at = 0; !rc && at < len; at += 23) {
        size_t n = len - at;
        rc = drive_xml_in_feed(&p.input, body + at, n < 23 ? n : 23);
    }
    if (!rc)
        rc = drive_prop_xml_finish(&p);
    drive_xml_in_close(&p.input);
    out[0] = rc ? 0 : (uint8_t)p.kind;
    size_t used = 1;
    for (unsigned i = 0; !rc && i < p.count; i++) {
        used += put_text(out + used, drive_prop_space(&p, i));
        used += put_text(out + used, drive_prop_local(&p, i));
    }
    probe_hex(out, used);
}

void probe_webdav_propfind(const struct probe_req *r)
{
    probe_properties(r, DRIVE_PROP_NAMED);
}

void probe_webdav_proppatch(const struct probe_req *r)
{
    probe_properties(r, DRIVE_PROP_PATCH);
}
