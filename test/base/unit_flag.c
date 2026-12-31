/* Go flag package syntax, time.ParseDuration, envknob.Bool and envknob.RegisterDuration, with
 * results from the Go docs. */
#define _POSIX_C_SOURCE 200809L
#include "../support/check.h"
#include "base/flag.h"
#include "base/flag_duration.h"
#include "base/flag_env.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int parse(const struct flag *flags, size_t n, int once, int argc, char **argv,
                 struct flag_set *s)
{
    static struct flag_table table;
    table = (struct flag_table){flags, n};
    *s = (struct flag_set){.find = flag_table_find, .ctx = &table, .once = once};
    return flag_parse(s, argc, argv);
}

static void error(const struct flag *flags, size_t n, int argc, char **argv, const char *text)
{
    struct flag_set s;
    CHECK(parse(flags, n, 1, argc, argv, &s) == FLAG_ERROR);
    CHECK_STR(s.error, text);
}

/* strconv.ParseBool's spellings; unset or empty is false; anything else exits, as envknob. */
static void env_bool(void)
{
    CHECK(!unsetenv("UNIT_FLAG_KNOB") && !flag_env_bool("UNIT_FLAG_KNOB"));
    CHECK(!setenv("UNIT_FLAG_KNOB", "", 1) && !flag_env_bool("UNIT_FLAG_KNOB"));
    CHECK(!setenv("UNIT_FLAG_KNOB", "T", 1) && flag_env_bool("UNIT_FLAG_KNOB"));
    CHECK(!setenv("UNIT_FLAG_KNOB", "False", 1) && !flag_env_bool("UNIT_FLAG_KNOB"));
    CHECK(!setenv("UNIT_FLAG_KNOB", "yes", 1));
    pid_t child = fork();
    if (!child) {
        (void)flag_env_bool("UNIT_FLAG_KNOB");
        _exit(0);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 1);
}

/* time.ParseDuration's values; unset or empty is 0; anything else exits, as envknob. */
static void env_duration(void)
{
    CHECK(!unsetenv("UNIT_FLAG_KNOB") && flag_env_duration("UNIT_FLAG_KNOB") == 0);
    CHECK(!setenv("UNIT_FLAG_KNOB", "", 1) && flag_env_duration("UNIT_FLAG_KNOB") == 0);
    CHECK(!setenv("UNIT_FLAG_KNOB", "1m30s", 1) &&
          flag_env_duration("UNIT_FLAG_KNOB") == 90000000000);
    CHECK(!setenv("UNIT_FLAG_KNOB", "-1s", 1) &&
          flag_env_duration("UNIT_FLAG_KNOB") == -1000000000);
    CHECK(!setenv("UNIT_FLAG_KNOB", "5", 1));
    pid_t child = fork();
    if (!child) {
        (void)flag_env_duration("UNIT_FLAG_KNOB");
        _exit(0);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 1);
}

int main(void)
{
    env_bool();
    env_duration();
    int b = 0, bg = 0, yes = 0;
    const char *s = "default", *conflict = "";
    int64_t d = 0;
    uint16_t port = 7;
    const struct flag flags[] = {FLAG_ROW("b", FLAG_BOOL, &b),
                                 FLAG_ROW("s", FLAG_STRING, &s),
                                 FLAG_ROW("timeout", FLAG_DURATION, &d),
                                 FLAG_ROW("port", FLAG_PORT, &port),
                                 FLAG_ROW("bg", FLAG_BG, &bg),
                                 FLAG_ROW("yes", FLAG_TRUE, &yes),
                                 FLAG_ROW("conflict", FLAG_CONFLICT, &conflict)};
    enum {
        N = sizeof flags / sizeof flags[0]
    };
    struct flag_set set;
    char *argv1[] = {"--b", "-s", "x", "--timeout=1.5s", "-port=0", "rest", "-b"};
    CHECK(parse(flags, N, 0, 7, argv1, &set) == 5);
    CHECK(b == 1 && !strcmp(s, "x") && d == 1500000000 && port == 0 && set.given == 15);
    char *argv2[] = {"-b=false", "--", "-s"};
    CHECK(parse(flags, N, 0, 3, argv2, &set) == 2 && b == 0);
    char *again[] = {"-b", "-b=false"};
    CHECK(parse(flags, N, 0, 2, again, &set) == 2 && b == 0);
    char *custom[] = {"-bg=0", "-yes", "-conflict=Rename"};
    CHECK(parse(flags, N, 1, 3, custom, &set) == 3 && !bg && yes && !strcmp(conflict, "Rename"));
    char *bad[][2] = {
        {"-nope", ""}, {"-s", NULL}, {"-b=maybe", ""}, {"---x", ""}, {"-port=:1", ""}};
    for (unsigned i = 0; i < 5; i++)
        CHECK(parse(flags, N, 0, bad[i][1] ? 2 : 1, bad[i], &set) == FLAG_ERROR);
    char *twice[] = {"-b", "-b"};
    error(flags, N, 2, twice, "invalid boolean flag b: flag provided multiple times");
    char *twice_value[] = {"-s=a", "-s", "b"};
    error(flags, N, 3, twice_value,
          "invalid value \"b\" for flag -s: flag provided multiple times");
    char *bad_bg[] = {"-bg=x\n\"\\\xff"};
    error(flags, N, 1, bad_bg,
          "invalid boolean value \"x\\n\\\"\\\\\\xff\" for -bg: "
          "strconv.ParseBool: parsing \"x\\n\\\"\\\\\\xff\": invalid syntax");
    char *bad_port[] = {"-port", "x\n"};
    error(flags, N, 2, bad_port, "invalid value \"x\\n\" for flag -port: not a valid number");
    char *bad_yes[] = {"-yes=false"};
    error(flags, N, 1, bad_yes,
          "invalid boolean value \"false\" for -yes: unsupported value; only 'true' is allowed");
    char *bad_conflict[] = {"-conflict", "x"};
    error(flags, N, 2, bad_conflict,
          "invalid value \"x\" for flag -conflict: \"x\" is not one of (skip|overwrite|rename)");
    char *help[] = {"-help"};
    CHECK(parse(flags, N, 0, 1, help, &set) == FLAG_HELP);

    static const struct {
        const char *in;
        int64_t ns;
    } ok[] = {
        {"0", 0},
        {"5s", 5000000000},
        {"1m30s", 90000000000},
        {"-1.5h", -5400000000000},
        {".5ms", 500000},
        {"1\xc2\xb5s", 1000},
        {"2h45m", 9900000000000},
        {"9223372036854775807ns", INT64_MAX},
        {"-9223372036854775808ns", INT64_MIN},
        {"-9223372036.854775808s", INT64_MIN},
        {"-9223372036854775807ns1ns", INT64_MIN},
        {"0.999999999999999999999ns", 1},
        {".0019us", 1},
        {".0019\xc2\xb5s", 1},
        {".0019\xce\xbcs", 1},
        {".0000019ms", 1},
        {".000000009s", 9},
        {"0.000000000019m", 1},
        {"0.000000000009h", 32},
        {"0.000000000009h0.000000000019m", 33},
    };
    for (unsigned i = 0; i < sizeof ok / sizeof ok[0]; i++)
        CHECK(!flag_duration_parse(ok[i].in, &d) && d == ok[i].ns);
    static const char *const no[] = {
        "",
        "1",
        "s",
        "1x",
        ".s",
        "3000000h",
        "9223372036854775808ns",
        "-9223372036.854775809s",
        "-9223372036854775807ns2ns",
        "9223372036854775807ns9223372036.999999999s",
    };
    for (unsigned i = 0; i < sizeof no / sizeof no[0]; i++)
        CHECK(flag_duration_parse(no[i], &d) == -1);
    char quoted[128];
    char *quoted_args[] = {"space quote\" back\\slash", "\a\b\f\n\r\t\v\177"};
    flag_quote_args(quoted, sizeof quoted, 2, quoted_args);
    CHECK_STR(quoted, "[\"space quote\\\" back\\\\slash\" \"\\a\\b\\f\\n\\r\\t\\v\\x7f\"]");
    CHECK(flag_quote(quoted, 4, "abc") == 5 && !strcmp(quoted, "\"ab"));
    return 0;
}
