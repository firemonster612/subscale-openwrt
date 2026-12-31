/* Parsing and LocalAPI candidates used by the hidden shell callback. */
#ifndef SUBSCALE_CLI_COMPLETION_H
#define SUBSCALE_CLI_COMPLETION_H
#include "base/flag.h"
#include "cli/cli_catalog.h"
#include <stdbool.h>
#include <stdint.h>

#ifndef UTS_OMIT_COMPLETION
/* The Go flagset's name when it differs from the command name. */
void cli_catalog_flagset_name(unsigned index, char out[CLI_PATH_MAX]);

struct cli_completion_flags {
    uint64_t given;
    const char **socket_path;
    const char *error;
};

/* Parse an already split flag list, retaining flags set by the outer invocation. */
int cli_completion_parse_flags(unsigned command, int argc, char **argv,
                               struct cli_completion_flags *flags);
void cli_completion_root_flags(uint64_t given, const char **socket_path);

flag_validate cli_completion_validate_flag;
void cli_completion_conflicts(const char *prefix);

enum cli_completion_directive {
    CLI_COMPLETE_DEFAULT = 0,
    CLI_COMPLETE_ERROR = 1,
    CLI_COMPLETE_NO_FILES = 4
};

struct cli_status;
struct cli_profiles;
void cli_completion_peers(const struct cli_status *status, bool exit_only, bool descs);
void cli_completion_profiles(const struct cli_profiles *profiles, bool descs);
#else
static inline void cli_completion_root_flags(uint64_t given, const char **socket_path)
{
    (void)given;
    (void)socket_path;
}
#endif
#endif
