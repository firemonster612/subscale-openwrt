/* Test-only entry points into SSH connections, for what only a client's key exchange or the
 * connection's socket would otherwise do. Product code never calls these. */
#ifndef SUBSCALE_SSH_TESTING_H
#define SUBSCALE_SSH_TESTING_H

#include <stddef.h>
#include <stdint.h>

struct ssh_conn;
/* c, reset for a new connection, as its first key exchange leaves it: ready for
 * authentication, both directions keyed with key. */
void ssh_test_keyed(struct ssh_conn *c, const uint8_t key[64]);
/* Moves the bytes c has queued for its peer into out, as a socket write that takes them all
 * does: their length, or 0 when nothing is queued or they do not fit cap (then nothing
 * moves). */
size_t ssh_test_take_sent(struct ssh_conn *c, uint8_t *out, size_t cap);
#endif
