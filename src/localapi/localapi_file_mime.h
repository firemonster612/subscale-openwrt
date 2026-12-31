/* MIME parameter parsing for LocalAPI multipart Taildrop requests. */
#ifndef SUBSCALE_LOCALAPI_FILE_MIME_H
#define SUBSCALE_LOCALAPI_FILE_MIME_H
#include <stddef.h>

/* Parse the media type and extract the named parameter, or "" if absent. */
const char *localapi_file_mime_parameter(const char *text, const char *name, char *out, size_t cap);
#endif
