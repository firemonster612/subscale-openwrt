/* What a serve-config request keeps in its state: the If-Match header and its admin check. */
#ifndef SUBSCALE_LOCALAPI_SERVE_INTERNAL_H
#define SUBSCALE_LOCALAPI_SERVE_INTERNAL_H
#include "localapi/localapi_internal.h"
#include "localapi/localapi_sudo.h"
struct serve_request {
    char etag[66];
    struct localapi_sudo sudo;
    struct localapi_req *request;
    void (*done)(struct localapi_req *r);
};
LOCALAPI_STATE(serve_request_of, struct serve_request);
#endif
