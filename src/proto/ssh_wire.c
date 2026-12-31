/* Encode SSH fields and authenticate bounded packets without socket I/O. */
#include "proto/ssh_wire.h"
#include "base/bytes.h"
#include "crypto/crypto_ssh.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

int ssh_wire_u32(struct ssh_slice *in, uint32_t *value)
{
    if (in->n < 4)
        return -1;
    *value = be32(in->p);
    in->p += 4;
    in->n -= 4;
    return 0;
}

int ssh_wire_string(struct ssh_slice *in, struct ssh_slice *value)
{
    if (in->n < 4 || be32(in->p) > in->n - 4)
        return -1;
    value->n = be32(in->p);
    value->p = in->p + 4;
    in->p += 4 + value->n;
    in->n -= 4 + value->n;
    return 0;
}

int ssh_wire_mpint(struct ssh_slice *in, struct ssh_slice *value)
{
    struct ssh_slice cursor = *in, v;
    if (ssh_wire_string(&cursor, &v))
        return -1;
    if (v.n && ((v.p[0] & 128) || (v.p[0] == 0 && (v.n == 1 || !(v.p[1] & 128)))))
        return -1;
    if (v.n && !v.p[0]) {
        v.p++;
        v.n--;
    }
    *value = v;
    *in = cursor;
    return 0;
}

int ssh_wire_is(struct ssh_slice s, const char *text)
{
    return s.n == strlen(text) && !memcmp(s.p, text, s.n);
}
int ssh_wire_names(struct ssh_slice names)
{
    size_t length = 0;
    for (size_t i = 0; i < names.n; i++) {
        uint8_t c = names.p[i];
        if (c == ',') {
            if (!length)
                return -1;
            length = 0;
        } else if (c < 33 || c > 126 || ++length > 64)
            return -1;
    }
    return names.n && !length ? -1 : 0;
}

int ssh_wire_put_u32(struct ssh_writer *out, uint32_t value)
{
    if (out->n > out->cap || out->cap - out->n < 4)
        return -1;
    put_be32(out->p + out->n, value);
    out->n += 4;
    return 0;
}

int ssh_wire_put_string(struct ssh_writer *out, struct ssh_slice value)
{
    if (value.n > UINT32_MAX || out->n > out->cap || out->cap - out->n < 4 ||
        value.n > out->cap - out->n - 4)
        return -1;
    ssh_wire_put_u32(out, (uint32_t)value.n);
    /* value may already sit where it goes, as a banner decoded in place does. */
    if (value.n)
        memmove(out->p + out->n, value.p, value.n);
    out->n += value.n;
    return 0;
}

int ssh_wire_put_mpint(struct ssh_writer *out, struct ssh_slice value)
{
    while (value.n && !value.p[0]) {
        value.p++;
        value.n--;
    }
    size_t pad = value.n && (value.p[0] & 128) ? 1 : 0;
    if (value.n > UINT32_MAX - pad || out->n > out->cap || out->cap - out->n < 4 + pad ||
        value.n > out->cap - out->n - 4 - pad)
        return -1;
    ssh_wire_put_u32(out, (uint32_t)(value.n + pad));
    if (pad)
        out->p[out->n++] = 0;
    if (value.n)
        memcpy(out->p + out->n, value.p, value.n);
    out->n += value.n;
    return 0;
}

int ssh_wire_strict(struct ssh_wire *s)
{
    if (s->failed || s->seq != 1)
        return -1;
    s->strict = 1;
    return 0;
}

void ssh_wire_newkeys(struct ssh_wire *s, const uint8_t key[64])
{
    memcpy(s->key, key, sizeof s->key);
    s->keyed = 1;
    s->packets = 0;
    if (s->strict)
        s->seq = 0;
}

int ssh_wire_size(const struct ssh_wire *s, const uint8_t header[4])
{
    if (s->failed || s->packets > UINT32_MAX)
        return -1;
    uint8_t length[4];
    if (s->keyed)
        crypto_ssh_length(length, header, s->key, (uint32_t)s->seq);
    else
        memcpy(length, header, sizeof length);
    uint32_t n = be32(length);
    if (n < 6 || n > SSH_PACKET_MAX || (n + (s->keyed ? 0 : 4)) % 8)
        return -1;
    return (int)n + 4 + (s->keyed ? 16 : 0);
}

int ssh_wire_seal(struct ssh_wire *s, uint8_t *packet, size_t capacity, size_t payload_len,
                  const uint8_t padding[12])
{
    if (s->failed || s->packets > UINT32_MAX || !payload_len || payload_len > SSH_PACKET_MAX - 5)
        return -1;
    size_t pad = 8 - ((s->keyed ? 1 : 5) + payload_len) % 8;
    if (pad < 4)
        pad += 8;
    size_t body = 1 + payload_len + pad, total = 4 + body + (s->keyed ? 16 : 0);
    if (body > SSH_PACKET_MAX || capacity < total)
        return -1;
    put_be32(packet, (uint32_t)body);
    packet[4] = (uint8_t)pad;
    memcpy(packet + 5 + payload_len, padding, pad);
    if (s->keyed)
        crypto_ssh_seal(packet, 4 + body, s->key, (uint32_t)s->seq);
    s->seq++;
    s->packets++;
    return (int)total;
}

int ssh_wire_open(struct ssh_wire *s, uint8_t *packet, size_t n, struct ssh_slice *payload)
{
    payload->p = NULL;
    payload->n = 0;
    if (n < 4 || n > SSH_PACKET_MAX + SSH_PACKET_OVERHEAD || ssh_wire_size(s, packet) != (int)n ||
        (s->keyed && crypto_ssh_open(packet, n, s->key, (uint32_t)s->seq)))
        goto invalid;
    size_t body = be32(packet), pad = packet[4];
    if (pad < 4 || pad + 1 >= body)
        goto invalid;
    *payload = (struct ssh_slice){packet + 5, body - pad - 1};
    s->seq++;
    s->packets++;
    return 0;
invalid:
    s->failed = 1;
    return -1;
}
