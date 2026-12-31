/* The shorthand localapi_routes.c writes its rows in. A row lists its fields in this order:
 * path, methods, wrong_method, write_methods, denied, header_hook, body_kind, serve. */
#ifndef SUBSCALE_LOCALAPI_ROUTE_ROWS_H
#define SUBSCALE_LOCALAPI_ROUTE_ROWS_H
#include "localapi/localapi_handlers.h"

/* Any uid, any method: for a handler that changes nothing. Others list write_methods, denied. */
#define LOCAL_READ_ONLY_ROUTE(pattern, handler) \
    {.path = (pattern), \
     .methods = LOCALAPI_ANY, \
     .write_methods = LOCALAPI_WRITE_NONE, \
     .serve = (handler)}
#ifndef UTS_OMIT_DRIVE
#define LOCAL_DRIVE_ROUTES \
    {.path = "drive/shares", \
     .methods = LOCALAPI_ANY, \
     .write_methods = LOCALAPI_WRITE_NONE, \
     .serve = localapi_serve_drive_shares}, \
        {.path = "drive/fileserver-address", \
         .methods = LOCALAPI_ANY, \
         .write_methods = LOCALAPI_WRITE_NONE, \
         .serve = localapi_serve_drive_address},
#else
#define LOCAL_DRIVE_ROUTES
#endif
/* A row the reference registers whatever the build, whose every field depends on one
 * feature: has is that feature's UTS_HAS_ flag, and the fields after the pattern are the row
 * with the feature. Without it the row is absent(pattern). The flag picks the whole row, so no
 * field can be left unguarded. */
#define LOCAL_FEATURE_ROUTE(has, absent, pattern, ...) \
    LOCAL_FEATURE_PICK(has, absent, pattern, __VA_ARGS__)
#define LOCAL_FEATURE_PICK(has, absent, pattern, ...) \
    LOCAL_FEATURE_##has(absent, pattern, __VA_ARGS__)
#define LOCAL_FEATURE_1(absent, pattern, ...) {.path = (pattern), __VA_ARGS__}
#define LOCAL_FEATURE_0(absent, pattern, ...) absent(pattern)
/* The reference's answer on a route of a feature it was built without. */
#define LOCAL_UNAVAILABLE(pattern) LOCAL_READ_ONLY_ROUTE(pattern, localapi_serve_unavailable)
/* A path the reference leaves unregistered: no handler, so the server answers 404 as for
 * any unknown path, but as an upload does, before reading the body. */
#define LOCAL_UNREGISTERED_UPLOAD(pattern) \
    {.path = (pattern), \
     .methods = LOCALAPI_ANY, \
     .write_methods = LOCALAPI_WRITE_NONE, \
     .body_kind = LOCALAPI_BODY_UPLOAD}

#endif
