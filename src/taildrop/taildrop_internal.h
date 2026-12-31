/* Private helpers for Taildrop's inbox and partial-file cleanup. */
#ifndef SUBSCALE_TAILDROP_INTERNAL_H
#define SUBSCALE_TAILDROP_INTERNAL_H
#include "taildrop/taildrop.h"
#include <time.h>

#define TAILDROP_PARTIAL_SUFFIX ".partial"
#define TAILDROP_DELETED_SUFFIX ".deleted"

enum taildrop_result taildrop_partial_name(char out[TAILDROP_NAME_SIZE], const char *id,
                                           const char *name);
/* ".<id>.partial", or ".partial" for an empty id; INVALID_NAME when id has a character
 * outside [A-Za-z0-9_-] or the suffix does not fit cap. */
enum taildrop_result taildrop_partial_suffix(char *out, size_t cap, const char *id);
int taildrop_partial_active(const char *name);
/* The logged-in user's inbox directory, or -1 while there is none. */
int taildrop_inbox_dir(void);
void taildrop_cleanup_inbox(int fd);
void taildrop_cleanup_mark_received(void);
void taildrop_cleanup_interrupted(int fd, int current_inbox, struct timespec first_interruption);
#endif
