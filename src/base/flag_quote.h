/* strconv.Quote, for CLI errors that show arguments. */
#ifndef SUBSCALE_FLAG_QUOTE_H
#define SUBSCALE_FLAG_QUOTE_H
#include <stddef.h>

/* Go's %q of a []string, e.g. ["a" "b"], for errors about leftover arguments. */
void flag_quote_args(char *out, size_t cap, int argc, char **argv);
/* A double-quoted argument, as strconv.Quote; returns the required bytes, excluding NUL. */
size_t flag_quote(char *out, size_t cap, const char *text);
/* flag_quote of len bytes, which may hold NULs or invalid UTF-8 (escaped as Go does). */
size_t flag_quote_bytes(char *out, size_t cap, const void *bytes, size_t len);
#endif
