/* An independent diagnostic portmapper, never sharing a live daemon mapping. */
#include "portmap/portmap.h"
#include "portmap/portmap_internal.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>

static struct {
    struct portmap_state mapper;
    struct portmap_diagnostic options;
} diagnostics[PORTMAP_DIAGNOSTICS];

int portmap_diagnostic_start(uint16_t port, const struct portmap_diagnostic *options)
{
    size_t idle = PORTMAP_DIAGNOSTICS;
    for (size_t i = 0; i < PORTMAP_DIAGNOSTICS; i++) {
        if (diagnostics[i].mapper.phase == PORTMAP_IDLE) {
            if (idle == PORTMAP_DIAGNOSTICS)
                idle = i;
        } else if (diagnostics[i].options.ctx == options->ctx) {
            errno = EBUSY;
            return -1;
        }
    }

    if (idle == PORTMAP_DIAGNOSTICS) {
        errno = EBUSY;
        return -1;
    }
    diagnostics[idle].options = *options;
    return portmap_start_state(&diagnostics[idle].mapper, port, NULL, &diagnostics[idle].options);
}

void portmap_diagnostic_stop(void *ctx)
{
    for (size_t i = 0; i < PORTMAP_DIAGNOSTICS; i++)
        if (diagnostics[i].mapper.phase != PORTMAP_IDLE && diagnostics[i].options.ctx == ctx) {
            portmap_stop_state(&diagnostics[i].mapper);
            return;
        }
}
