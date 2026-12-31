/* The CLI frame walks the pinned command tree, parses each command's flags
 * once with Go's rules, prints help and parse errors as the reference does,
 * and runs the command's handler from cli_commands.h.
 *
 * A handler gets the arguments left after its flags and returns the exit
 * code (cli_fail for an error). It reads its flags with the accessors below:
 * name is one of the command's flags in docs/cli-reference.json, read with the
 * accessor for its type, or the CLI exits with an internal error. fallback is
 * the value when the flag was not given. */
#ifndef SUBSCALE_CLI_FRAME_H
#define SUBSCALE_CLI_FRAME_H
#include <stdint.h>

typedef int cli_handler(int argc, char **argv);
int cli_frame(int argc, char **argv, const char **socket_path);
void cli_frame_clear(void);

/* Whether the flag was given, and how many of the command's flags were
 * (flag.FlagSet.NFlag). */
int cli_flag_given(const char *name);
int cli_flag_count(void);
/* bool flags, including notFalseVar and bgBoolFlag. */
int cli_flag_bool(const char *name, int fallback);
/* string flags, including onConflict and SchemaVersion, as given. */
const char *cli_flag_str(const char *name, const char *fallback);
/* The shared output format after applying --format and --json in argv order. */
const char *cli_flag_format(void);
/* int flags, and duration flags in nanoseconds. */
int64_t cli_flag_int(const char *name, int64_t fallback);
uint64_t cli_flag_uint(const char *name, uint64_t fallback);
/* Prints the running command's help and returns 0: an Exec that returns
 * flag.ErrHelp. */
cli_handler cli_usage;
/* Fails with "too many non-flag arguments" when any are left after the flags. */
int cli_reject_args(int argc, char **argv);
#endif
