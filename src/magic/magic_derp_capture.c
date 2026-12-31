/* Capture the authenticated plaintext of disco frames streamed by DERP. */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "base/key.h"
#include "magic/magic_derp_internal.h"
#include "magic/magic_disco_internal.h"
#include "proto/disco.h"
#include <stddef.h>
#include <stdint.h>
#include <sys/mman.h>
#include <unistd.h>

enum {
    DERP_CAPTURE_MAX = 32 * 1024 /* A bigger record cannot fit one LocalAPI output buffer. */
};

void magic_derp_capture_drop(struct magic_derp_stream *s)
{
    if (s->capture_fd) {
        close(s->capture_fd - 1);
        s->capture_fd = 0;
    }
}

static void emit(struct magic_derp_stream *s, int fd, size_t n, disco_plain_fn *tap)
{
    const uint8_t *p = mmap(NULL, n, PROT_READ, MAP_PRIVATE, fd, 0);
    if (p == MAP_FAILED)
        return;
    struct disco_envelope envelope;
    if (!disco_envelope_parse(&envelope, p, n)) {
        const struct disco_shared *shared = magic_disco_shared(&s->from, &envelope.sender);
        if (shared) {
            struct disco_msg msg;
            (void)disco_open_envelope_tap(&msg, &envelope, shared, tap, &s->from);
        }
    }
    munmap((void *)p, n);
}

void magic_derp_capture_feed(struct magic_derp_stream *s, const uint8_t *p, size_t n, size_t offset,
                             size_t total)
{
    disco_plain_fn *tap = magic_disco_capture();
    if (!offset && !s->capture_fd && tap && total <= DERP_CAPTURE_MAX)
        s->capture_fd = memfd_create("subscale-disco-capture", MFD_CLOEXEC) + 1;
    if (!s->capture_fd)
        return;
    int fd = s->capture_fd - 1;
    if (!tap || write_all(fd, p, n)) {
        magic_derp_capture_drop(s);
        return;
    }
    if (offset + n == total) {
        emit(s, fd, total, tap);
        magic_derp_capture_drop(s);
    }
}
