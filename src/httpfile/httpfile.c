/* Plan a seekable file response using Go ServeContent validators and byte ranges. */
#include "httpfile/httpfile.h"
#include "base/ascii.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "httpfile/httpfile_internal.h"
#include "proto/http_date.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static int parse_date(const char *s, int64_t *out)
{
    return http_date_parse(s, strlen(s), out);
}
static int get_or_head(const struct httpfile_request *r)
{
    return !strcmp(r->method, "GET") || !strcmp(r->method, "HEAD");
}
int httpfile_not_modified(const struct httpfile_request *r, int64_t modified)
{
    int64_t date;
    return get_or_head(r) && !parse_date(r->modified, &date) && modified <= date;
}
/* The Go scanner accepts a leading weak marker and opaque bytes inside the quotes. */
static size_t scan_etag(const char *s)
{
    const char *p = s;
    if (!strncmp(p, LIT("W/")))
        p += 2;
    if (*p++ != '"')
        return 0;
    for (; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '"')
            return (size_t)(p + 1 - s);
        if (c < 0x21 || c == 0x7f)
            break;
    }
    return 0;
}

static int tag_equal(const char *s, size_t n, const char *etag)
{
    return etag && strlen(etag) == n && !memcmp(s, etag, n);
}

static int tag_list_matches(const char *s, const char *etag, int weak)
{
    while (*s) {
        if (ascii_is_blank((unsigned char)*s) || *s == ',') {
            s++;
            continue;
        }
        if (*s == '*')
            return 1;
        size_t n = scan_etag(s);
        if (!n)
            return 0;
        size_t prefix = weak && *s == 'W' ? 2 : 0;
        if ((weak || *s == '"') && tag_equal(s + prefix, n - prefix, etag))
            return 1;
        s += n;
    }
    return 0;
}

static unsigned conditional(const struct httpfile_request *r, int64_t modified)
{
    if (*r->ifmatch && !tag_list_matches(r->ifmatch, r->etag, 0))
        return 412;
    int64_t date;
    if (!*r->ifmatch && !parse_date(r->unmodified, &date) && modified > date)
        return 412;
    if (tag_list_matches(r->ifnone, r->etag, 1))
        return get_or_head(r) ? 304 : 412;
    return !*r->ifnone && httpfile_not_modified(r, modified) ? 304 : 200;
}

static int range_matches(const struct httpfile_request *r, int64_t modified)
{
    if (!*r->ifrange || !get_or_head(r))
        return 1;
    size_t n = scan_etag(r->ifrange);
    if (n)
        return *r->ifrange == '"' && tag_equal(r->ifrange, n, r->etag);
    int64_t date;
    return !parse_date(r->ifrange, &date) && date == modified;
}

size_t httpfile_content_range(char *out, size_t cap, const struct httpfile_range *range,
                              int64_t size)
{
    return fmt(out, cap, "bytes %lld-%lld/%lld", (long long)range->start,
               (long long)(range->start + range->length - 1), (long long)size);
}

struct httpfile_plan httpfile_plan(const struct httpfile_request *r, int64_t size, int64_t modified)
{
    struct httpfile_plan plan = {
        .status = conditional(r, modified),
        .length = (uint64_t)size,
        .ranges.size = size,
    };
    if (plan.status != 200) {
        if (plan.status == 412)
            plan.error_body = "";
        return plan;
    }
    if (!range_matches(r, modified))
        return plan;
    enum httpfile_range_result result = httpfile_parse_ranges(r->range, &plan.ranges);
    if (result != HTTPFILE_RANGE_OK) {
        plan.status = 416;
        if (result == HTTPFILE_RANGE_NO_OVERLAP) {
            plan.error_body = "invalid range: failed to overlap\n";
            fmt(plan.content_range, sizeof plan.content_range, "bytes */%lld", (long long)size);
        } else {
            plan.error_body = "invalid range\n";
        }
    } else if (plan.ranges.count) {
        plan.status = 206;
        if (plan.ranges.count == 1) {
            const struct httpfile_range *range = &plan.ranges.parts[0];
            plan.length = (uint64_t)range->length;
            httpfile_content_range(plan.content_range, sizeof plan.content_range, range, size);
        }
    }
    return plan;
}
