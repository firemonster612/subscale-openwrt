/* Adapt shared seekable file responses and Serve directory listings to the event loop. */
#define _POSIX_C_SOURCE 200809L
#include "httpfile/httpfile.h"
#include "proto/http1.h"
#include "proto/http_date.h"
#include "serve/serve_file_internal.h"
#include "serve/serve_http_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>

static void file_error(struct serve_http_conn *c, const struct httpfile_plan *plan)
{
    const struct http1_header h[] = {
        {plan->status == 416 ? "Content-Type" : NULL, "text/plain; charset=utf-8"},
        {plan->status == 416 ? "X-Content-Type-Options" : NULL, "nosniff"},
        {*plan->content_range ? "Content-Range" : NULL, plan->content_range}};
    serve_file_close(c);
    serve_http_respond(c, plan->status, h, 3, plan->error_body, strlen(plan->error_body));
}

static int listing_response(struct serve_http_conn *c, const struct httpfile_request *request,
                            int64_t mtime, struct serve_scratch *scratch)
{
    if (httpfile_not_modified(request, mtime)) {
        serve_file_close(c);
        serve_http_respond(c, 304, NULL, 0, NULL, 0);
        return 0;
    }
    /* A small listing is rendered in the scratch's line; a large one streams chunked. */
    enum serve_dir_listing listing = serve_file_directory(c, scratch);
    if (listing == SERVE_DIR_FAILED)
        return -1;
    uint64_t length = listing == SERVE_DIR_STREAMED ? SERVE_BODY_UNKNOWN : c->file.left;
    const char *body = listing == SERVE_DIR_STREAMED ? NULL : scratch->line;
    if (body)
        serve_file_close(c);
    char modified[30];
    http_date_format(modified, mtime);
    const struct http1_header h[] = {{"Last-Modified", modified},
                                     {"Content-Type", "text/html; charset=utf-8"}};
    serve_http_respond(c, 200, h, 2, body, length);
    return 0;
}

int serve_file_content(struct serve_http_conn *c, const struct serve_http_request *r,
                       const struct stat *st, const char *name, struct serve_scratch *scratch)
{
    const struct httpfile_request request = {
        .method = r->method,
        .range = r->range,
        .modified = r->modified,
        .unmodified = r->unmodified,
        .ifrange = r->ifrange,
        .ifmatch = r->ifmatch,
        .ifnone = r->ifnone,
    };
    if (S_ISDIR(st->st_mode))
        return listing_response(c, &request, st->st_mtime, scratch);
    if (!S_ISREG(st->st_mode))
        return -1;
    struct httpfile_plan plan = httpfile_plan(&request, st->st_size, st->st_mtime);
    if (plan.error_body) {
        file_error(c, &plan);
        return 0;
    }
    char modified[30], mime[HTTPFILE_TYPE_MAX], multipart_type[HTTPFILE_MULTIPART_TYPE_MAX];
    http_date_format(modified, st->st_mtime);
    const char *type = NULL;
    if (plan.status == 304)
        serve_file_close(c);
    else {
        type = httpfile_type(name, c->file.fd, mime);
        if (!type)
            type = "text/plain; charset=utf-8";
        plan.length = httpfile_body_start(&c->file.content, &plan, &type, multipart_type);
    }
    const struct http1_header h[] = {
        {"Last-Modified", modified},
        {"Content-Type", type},
        {plan.status == 304 ? NULL : "Accept-Ranges", "bytes"},
        {*plan.content_range ? "Content-Range" : NULL, plan.content_range}};
    serve_http_respond(c, plan.status, h, 4, NULL, plan.length);
    return 0;
}
