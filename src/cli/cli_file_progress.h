/* Terminal progress and the first-file warning are driven by the daemon's byte count. */
#ifndef SUBSCALE_CLI_FILE_PROGRESS_H
#define SUBSCALE_CLI_FILE_PROGRESS_H
#include "cli/cli_file.h"
#include "cli/cli_poll.h"

struct cli_file_target;
/* Poll up to two transfer fds while consuming bus updates and running timer callbacks.
 * A nonzero deadline can end the wait without I/O. */
int cli_file_poll(struct cli_file_progress *p, struct pollfd *io, unsigned count, int64_t deadline);
int cli_file_push(const struct cli_file_target *target, const char *name, const char *path,
                  const struct cli_file_source *source, bool first);
#endif
