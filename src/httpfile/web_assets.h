/* HTTP representations of the embedded Tailscale web bundle. */
#ifndef SUBSCALE_WEB_ASSETS_H
#define SUBSCALE_WEB_ASSETS_H
#include "httpfile/httpfile.h"
#include "proto/http1.h"
#include <stdint.h>

enum {
    WEB_ASSET_HEADERS = 8
};

struct web_asset;
struct web_asset_request {
    char range[256], ifmatch[128], ifnone[128];
    char modified[48], unmodified[48], ifrange[48];
    uint8_t zstd, encoding_seen;
};
struct web_asset_reply {
    struct httpfile_body body;
    const struct web_asset *asset;
    const char *type, *error;
    unsigned status;
    uint8_t encoded, chunked, cache, head;
    char length[24], content_range[80], multipart_type[HTTPFILE_MULTIPART_TYPE_MAX];
    char modified[30];
};

void web_assets_header(struct web_asset_request *r, const char *name, const char *value);
void web_assets_open(struct web_asset_reply *reply, const struct web_asset_request *r,
                     const char *method, const char *path);
size_t web_assets_headers(const struct web_asset_reply *reply,
                          struct http1_header out[WEB_ASSET_HEADERS]);
ssize_t web_assets_read(struct web_asset_reply *reply, char *out, size_t cap);
#endif
