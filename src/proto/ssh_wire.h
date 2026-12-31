/* Bounded sans-IO SSH fields and packet transport, with caller-owned buffers. */
#ifndef SUBSCALE_SSH_WIRE_H
#define SUBSCALE_SSH_WIRE_H
#include <stddef.h>
#include <stdint.h>

#define SSH_PACKET_MAX 35000
#define SSH_PACKET_OVERHEAD 20
enum ssh_msg {
    SSH_MSG_DISCONNECT = 1,
    SSH_MSG_IGNORE = 2,
    SSH_MSG_DEBUG = 4,
    SSH_MSG_SERVICE_REQUEST = 5,
    SSH_MSG_SERVICE_ACCEPT = 6,
    SSH_MSG_EXT_INFO = 7,
    SSH_MSG_KEXINIT = 20,
    SSH_MSG_NEWKEYS = 21,
    SSH_MSG_KEX_ECDH_INIT = 30,
    SSH_MSG_KEX_ECDH_REPLY = 31,
    SSH_MSG_USERAUTH_REQUEST = 50,
    SSH_MSG_USERAUTH_FAILURE = 51,
    SSH_MSG_USERAUTH_SUCCESS = 52,
    SSH_MSG_USERAUTH_BANNER = 53,
    SSH_MSG_USERAUTH_PK_OK = 60,
    SSH_MSG_GLOBAL_REQUEST = 80,
    SSH_MSG_REQUEST_SUCCESS = 81,
    SSH_MSG_REQUEST_FAILURE = 82,
    SSH_MSG_CHANNEL_OPEN = 90,
    SSH_MSG_CHANNEL_OPEN_CONFIRMATION = 91,
    SSH_MSG_CHANNEL_OPEN_FAILURE = 92,
    SSH_MSG_CHANNEL_WINDOW_ADJUST = 93,
    SSH_MSG_CHANNEL_DATA = 94,
    SSH_MSG_CHANNEL_EXTENDED_DATA = 95,
    SSH_MSG_CHANNEL_EOF = 96,
    SSH_MSG_CHANNEL_CLOSE = 97,
    SSH_MSG_CHANNEL_REQUEST = 98,
    SSH_MSG_CHANNEL_SUCCESS = 99,
    SSH_MSG_CHANNEL_FAILURE = 100,
    SSH_MSG_PING = 192,
    SSH_MSG_PONG = 193,
};
enum {
    SSH_KEX_METHOD_FIRST = 30,
    SSH_KEX_METHOD_LAST = 49
};
struct ssh_slice {
    const uint8_t *p;
    size_t n;
};
struct ssh_writer {
    uint8_t *p;
    size_t n, cap;
};
struct ssh_wire {
    uint8_t key[64];
    uint64_t packets;
    uint32_t seq;
    uint8_t keyed, strict, failed;
};
/* Readers leave the cursor unchanged on error. mpint accepts canonical nonnegative values. */
int ssh_wire_u32(struct ssh_slice *in, uint32_t *value);
int ssh_wire_string(struct ssh_slice *in, struct ssh_slice *value);
int ssh_wire_mpint(struct ssh_slice *in, struct ssh_slice *value);
int ssh_wire_names(struct ssh_slice names);
/* Whether s holds exactly text, as a name or method on the wire. */
int ssh_wire_is(struct ssh_slice s, const char *text);
int ssh_wire_put_u32(struct ssh_writer *out, uint32_t value);
int ssh_wire_put_string(struct ssh_writer *out, struct ssh_slice value);
int ssh_wire_put_mpint(struct ssh_writer *out, struct ssh_slice value);
/* Zero-init each direction. Enable strict immediately after its initial KEXINIT.
 * Install keys only AFTER this direction's NEWKEYS was sent/received. */
int ssh_wire_strict(struct ssh_wire *s);
void ssh_wire_newkeys(struct ssh_wire *s, const uint8_t key[64]);
/* Returns total frame bytes or -1 from a complete four-byte header. */
int ssh_wire_size(const struct ssh_wire *s, const uint8_t header[4]);
/* Payload is already at packet+5. Padding supplies 12 random bytes. Returns frame bytes/-1. */
int ssh_wire_seal(struct ssh_wire *s, uint8_t *packet, size_t capacity, size_t payload_len,
                  const uint8_t padding[12]);
/* n is exactly one frame. Decrypts in place, returns a borrowed payload, or -1.
 * Any invalid frame permanently fails this direction. */
int ssh_wire_open(struct ssh_wire *s, uint8_t *packet, size_t n, struct ssh_slice *payload);
#endif
