/* Content-type sniffing, as Go's net/http.DetectContentType. */
#ifndef SUBSCALE_SNIFF_H
#define SUBSCALE_SNIFF_H
#include <stddef.h>
#include <stdint.h>
enum {
    SNIFF_LEN = 512
};
/* The media type of data, judged from its first 512 bytes; never NULL. */
const char *sniff_content_type(const uint8_t *data, size_t n);
#endif
