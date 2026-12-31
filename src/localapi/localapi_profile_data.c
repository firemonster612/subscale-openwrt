/* LocalAPI request validation and publication for desktop profile settings. */
#define _GNU_SOURCE
#include "localapi/localapi_profile_data.h"
#include "base/ascii.h"
#include "base/fmt.h"
#include "ipn/ipn_profile_data.h"
#include "localapi/localapi_internal.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <unistd.h>

enum {
    PROFILE_DATA_REQUEST_MAX = IPN_PROFILE_DATA_MAX + 1024
};

static char localapi_profile_data_json[IPN_PROFILE_DATA_MAX];
static char localapi_profile_data_text[IPN_PROFILE_DATA_MAX];
static char localapi_profile_data_input[PROFILE_DATA_REQUEST_MAX];

void localapi_profile_data_json_init(struct json_w *w)
{
    json_w_init(w, localapi_profile_data_json, sizeof localapi_profile_data_json);
}

int localapi_profile_data_string(struct json_w *w, const char *field, const char *value, size_t n)
{
    if (!value || json_value_is_null(value, n))
        return 0;
    size_t len;
    if (json_value_string_n(value, n, localapi_profile_data_text, sizeof localapi_profile_data_text,
                            &len))
        return -1;
    if (len) {
        json_key(w, field);
        json_str(w, localapi_profile_data_text, len);
    }
    return 0;
}

static int valid_body(struct localapi_req *r, const char *body, size_t len)
{
    if (json_value_object_or_null(body, len))
        return 1;
    char error[128];
    struct json_parser p;
    json_init(&p, NULL, 0, NULL, NULL);
    int state = json_feed(&p, (const uint8_t *)body, len);
    if (!ascii_trim_space(&body, len))
        localapi_reply_error(r, 400, "EOF");
    else if (state == JSON_MORE)
        localapi_reply_error(r, 400, "unexpected EOF");
    else if (state == JSON_INVALID) {
        json_go_error(&p, error, sizeof error);
        localapi_reply_error(r, 400, error);
    } else
        localapi_reply_error(r, 400, "expected a JSON object");
    return 0;
}

struct profile_data_upload {
    localapi_profile_data_handler *apply;
    size_t len;
    int fd;
    unsigned error;
};
LOCALAPI_STATE(profile_data_upload, struct profile_data_upload);

static void cancel_upload(void *ctx)
{
    close(profile_data_upload(ctx)->fd);
}

static unsigned append_body(struct profile_data_upload *upload, const uint8_t *data, size_t n)
{
    if (n > PROFILE_DATA_REQUEST_MAX - upload->len)
        return 413;
    if (write_all(upload->fd, data, n))
        return 500;
    upload->len += n;
    return 0;
}

static unsigned read_body(const struct profile_data_upload *upload)
{
    for (size_t off = 0; off < upload->len;) {
        ssize_t n =
            pread(upload->fd, localapi_profile_data_input + off, upload->len - off, (off_t)off);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return 500;
        off += (size_t)n;
    }
    return 0;
}

static void receive_body(struct localapi_req *r, const uint8_t *data, size_t n)
{
    struct profile_data_upload *upload = profile_data_upload(r);
    if (data) {
        if (!upload->error)
            upload->error = append_body(upload, data, n);
        localapi_receive_resume(r);
        return;
    }
    /* A streaming reply can reuse the request's state area. */
    struct profile_data_upload finished = *upload;
    if (!finished.error)
        finished.error = read_body(&finished);
    close(finished.fd);
    localapi_defer(r, NULL);
    if (finished.error)
        localapi_reply_error(r, finished.error,
                             finished.error == 413 ? "request body too large"
                                                   : "reading profile data");
    else if (valid_body(r, localapi_profile_data_input, finished.len))
        finished.apply(r, localapi_profile_data_input, finished.len);
}

int localapi_profile_data_streams(const char *method)
{
    return !strcmp(method, "POST");
}

void localapi_profile_data_receive(struct localapi_req *r, localapi_profile_data_handler *apply)
{
    int fd = memfd_create("subscale-profile-data", MFD_CLOEXEC);
    if (fd < 0) {
        localapi_reply_error(r, 500, "reading profile data");
        return;
    }
    *profile_data_upload(r) = (struct profile_data_upload){.apply = apply, .fd = fd};
    localapi_receive(r, receive_body, cancel_upload);
    localapi_receive_resume(r);
}

void localapi_profile_data_reply(struct localapi_req *r, const struct json_w *w)
{
    if (w->overflow)
        localapi_reply_error(r, 500, "profile data too large");
    else
        localapi_reply_encoded(r, w);
}

void localapi_profile_data_save(struct localapi_req *r, enum ipn_profile_data_key key,
                                const struct json_w *w)
{
    const char *error =
        w->overflow ? "profile data too large" : ipn_profile_data_write(key, w->buf, w->len);
    if (error)
        localapi_reply_error(r, 500, error);
    else
        localapi_profile_data_reply(r, w);
}
