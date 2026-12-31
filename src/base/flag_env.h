/* Go's envknob: parsed settings from the environment. */
#ifndef SUBSCALE_FLAG_ENV_H
#define SUBSCALE_FLAG_ENV_H
#include <stdint.h>

/* envknob.Bool: whether the environment variable holds a strconv.ParseBool true value.
 * Unset or empty is false; any other value logs and exits, as envknob does. */
int flag_env_bool(const char *name);
int flag_env_bool_default_true(const char *name);
/* envknob.RegisterOptBool: -1 when unset, otherwise 0 or 1. */
int flag_env_opt_bool(const char *name);
/* envknob.RegisterDuration: the environment variable as a time.ParseDuration value in
 * nanoseconds. Unset or empty is 0; any other value that does not parse logs and exits. */
int64_t flag_env_duration(const char *name);
/* envknob.NoLogsNoSupport: FLAG_NO_LOGS_ENV, which --no-logs-no-support sets to "true",
 * read as strconv.ParseBool reads it. The one test of the logging opt-out. */
#define FLAG_NO_LOGS_ENV "TS_NO_LOGS_NO_SUPPORT"
int flag_env_no_logs_no_support(void);
enum {
    FLAG_ENV_FEATURE_NAME_MAX = 256
};
/* The raw TS_DISABLE_FEATURE setting, and an iterator over its normalized feature names. */
const char *flag_env_disabled_features(void);
int flag_env_next_disabled_feature(const char **list, char name[FLAG_ENV_FEATURE_NAME_MAX]);
#endif
