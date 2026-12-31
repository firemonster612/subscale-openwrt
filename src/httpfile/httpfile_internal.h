/* Shared range and media type helpers for HTTP file responses. */
#ifndef SUBSCALE_HTTPFILE_INTERNAL_H
#define SUBSCALE_HTTPFILE_INTERNAL_H
#include "httpfile/httpfile.h"
const char *httpfile_mime(const char *extension, const char *builtin,
                          char result[HTTPFILE_TYPE_MAX]);
enum httpfile_range_result {
    HTTPFILE_RANGE_OK,
    HTTPFILE_RANGE_INVALID,
    HTTPFILE_RANGE_NO_OVERLAP,
};
enum httpfile_range_result httpfile_parse_ranges(const char *s, struct httpfile_ranges *ranges);
size_t httpfile_content_range(char *out, size_t cap, const struct httpfile_range *range,
                              int64_t size);
#endif
