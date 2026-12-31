/* Go's envknob: parsed settings read from the environment. */
#include "base/flag_env.h"
#include "base/ascii.h"
#include "base/flag.h"
#include "base/flag_duration.h"
#include "base/flag_quote.h"
#include "base/lit.h"
#include "base/log.h"
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* envknob's log.Fatalf for a value its kind ("boolean", "duration") cannot parse. */
static _Noreturn void invalid(const char *kind, const char *name, const char *v)
{
    char quoted[256];
    (void)flag_quote(quoted, sizeof quoted, v);
    log_printf("invalid %s environment variable %s value %s", kind, name, quoted);
    exit(1);
}
static int env_bool(const char *name, int fallback)
{
    const char *v = getenv(name);
    int on = 0;
    if (!v || !*v)
        return fallback;
    if (flag_parse_bool(v, &on))
        invalid("boolean", name, v);
    return on;
}
int flag_env_bool(const char *name)
{
    return env_bool(name, 0);
}
int flag_env_bool_default_true(const char *name)
{
    return env_bool(name, 1);
}
int flag_env_opt_bool(const char *name)
{
    return env_bool(name, -1);
}
int64_t flag_env_duration(const char *name)
{
    const char *v = getenv(name);
    if (!v || !*v)
        return 0;
    int64_t ns = 0;
    if (flag_duration_parse(v, &ns))
        invalid("duration", name, v);
    return ns;
}

int flag_env_no_logs_no_support(void)
{
    const char *v = getenv(FLAG_NO_LOGS_ENV);
    int on = 0;
    return v && !flag_parse_bool(v, &on) && on;
}

const char *flag_env_disabled_features(void)
{
    static const char env[] = "TS_DISABLE_FEATURE";
    return getenv(env);
}

int flag_env_next_disabled_feature(const char **list, char name[FLAG_ENV_FEATURE_NAME_MAX])
{
    for (const char *p = *list; p && *p; p = *list) {
        const char *end = p + strcspn(p, ",");
        *list = *end ? end + 1 : NULL;
        size_t n = ascii_trim_space(&p, (size_t)(end - p));
        if (!n || n >= FLAG_ENV_FEATURE_NAME_MAX)
            continue;
        memcpy(name, p, n);
        name[n] = 0;
        ascii_lower_in_place(name);
        if (!strncmp(name, LIT("ts_omit_")))
            memmove(name, name + 8, n - 7);
        for (char *c = name; *c; c++)
            if (*c == '_')
                *c = '-';
        if (*name)
            return 1;
    }
    return 0;
}
