/* Compare streamed lockinfo decoding with the WebDAV fork. */
#include "../support/probe_io.h"
#include "base/bytes.h"
#include "drive/drive_lock.h"
#include "drive/drive_lock_xml.h"
#include "drive/drive_xml_in.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

void probe_webdav_lockinfo(const struct probe_req *r)
{
    struct drive_lock_xml p;
    uint8_t out[2 + DRIVE_LOCK_OWNER_MAX];
    size_t len;
    const uint8_t *body = probe_field(r, "hex", &len);
    if (!body || drive_lock_xml_begin(&p)) {
        probe_err("invalid");
        return;
    }
    unsigned status = 0;
    for (size_t at = 0; !status && at < len; at += 23) {
        size_t n = len - at;
        if (drive_xml_in_feed(&p.input, body + at, n < 23 ? n : 23))
            status = 400;
    }
    if (!status)
        (void)drive_lock_xml_finish(&p, &status);
    drive_xml_in_close(&p.input);
    put_be16(out, (uint16_t)status);
    size_t used = status ? 0 : p.owner_used;
    memcpy(out + 2, p.details.owner, used);
    probe_hex(out, 2 + used);
}
