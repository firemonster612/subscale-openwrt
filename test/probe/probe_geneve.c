#include "base/bytes.h"
#include "probe.h"
#include "proto/geneve.h"

void probe_geneve(const struct probe_req *r)
{
    size_t ncontrol, n;
    const uint8_t *control = probe_field(r, "control", &ncontrol);
    const uint8_t *p = probe_field(r, "hex", &n);
    if (!control || ncontrol != 1 || !p) {
        probe_err("invalid");
        return;
    }
    struct geneve_header header = {.control = control[0] != 0};
    if (geneve_decode(&header, p, n)) {
        probe_err("invalid");
        return;
    }
    /* Report decoded fields independently of the re-encoded header. */
    uint8_t out[GENEVE_FIXED_HEADER_SIZE + 8];
    if (geneve_encode(out, GENEVE_FIXED_HEADER_SIZE, &header)) {
        probe_err("encode");
        return;
    }
    uint8_t *fields = out + GENEVE_FIXED_HEADER_SIZE;
    fields[0] = header.version;
    fields[1] = header.control;
    put_be16(fields + 2, header.protocol);
    put_be32(fields + 4, header.vni);
    probe_hex(out, sizeof out);
}
