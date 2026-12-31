/* HTTP status mapping for the PeerAPI and LocalAPI adapters. */
#ifndef SUBSCALE_TAILDROP_HTTP_H
#define SUBSCALE_TAILDROP_HTTP_H
#include "taildrop/taildrop.h"

static inline unsigned taildrop_http_status(enum taildrop_result result)
{
    switch (result) {
    case TAILDROP_OK:
        return 200;
    case TAILDROP_PENDING:
        return 0; /* no reply until finalization completes */
    case TAILDROP_INVALID_NAME:
        return 400;
    case TAILDROP_NO_STORAGE:
        return 403;
    case TAILDROP_CONFLICT:
        return 409;
    case TAILDROP_IO:
        return 500;
    case TAILDROP_BUSY:
        return 503;
    case TAILDROP_NOT_FOUND:
        return 404;
    }
    return 500;
}
#endif
