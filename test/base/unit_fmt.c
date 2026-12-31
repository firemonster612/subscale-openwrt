/* Compare the bounded formatter with libc's independent implementation. */
#include "../support/check.h"
#include "base/base64.h"
#include "base/calendar.h"
#include "base/fmt.h"
#include "base/gotime.h"
#include "base/hex.h"
#include "base/lit.h"
#include "base/log.h"
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* Keep the independent libc oracle for fmt's behavior at every capacity. */
static int libc_format(char *dst, size_t cap, const char *format, ...)
{
    va_list args;
    va_start(args, format);
    int n = vsnprintf(dst, cap, format, args);
    va_end(args);
    return n;
}

#define CHECK_FORMAT(f, ...) \
    do { \
        for (size_t cap = 0; cap < 80; cap++) { \
            char a[80], b[80]; \
            memset(a, 0x55, sizeof a); \
            memset(b, 0x55, sizeof b); \
            const char *format = f; \
            int n = libc_format(a, cap, format, __VA_ARGS__); \
            CHECK(fmt(b, cap, format, __VA_ARGS__) == (size_t)n); \
            CHECK(memcmp(a, b, sizeof a) == 0); \
        } \
    } while (0)

static void compare_libc(void)
{
    CHECK_FORMAT("%s %.*s %c %%", "hello", 3, "world", '!');
    CHECK_FORMAT("%.*s", -1, "negative precision");
    CHECK_FORMAT("%12s %-12s %05c", "a", "b", 'c');
    CHECK_FORMAT("%s%*s%s %*d", "a", 7, "", "b", -5, 12);
    for (int i = -100; i <= 100; i++) {
        CHECK_FORMAT("%d %5d %05d %-5d %-05d", i, i, i, i, i);
        CHECK_FORMAT("%u %x %X %02x", (unsigned)i, (unsigned)i, (unsigned)i, (unsigned)i);
    }
    CHECK_FORMAT("%d %u", INT_MIN, UINT_MAX);
    CHECK_FORMAT("%ld %lu %lx", LONG_MIN, ULONG_MAX, ULONG_MAX);
    CHECK_FORMAT("%lld %llu %llx", LLONG_MIN, ULLONG_MAX, ULLONG_MAX);
    CHECK_FORMAT("%zu", (size_t)-1);
    CHECK_FORMAT("%zd", (ptrdiff_t)-4294967297LL);
    CHECK_FORMAT("%zd", (ptrdiff_t)-4);
    CHECK(fmt(NULL, 0, "hello") == 5);
    char pad[5];
    /* Widths past INT_MAX overflow printf's int result on purpose. Volatile formats keep GCC
     * from checking them as printf formats. */
    const char *volatile widest = "%2147483647s", *volatile wider = "%-999999999999s",
                         *volatile zeros = "%02147483647d", *volatile precise = "%.999999999999s";
    CHECK(fmt(pad, sizeof pad, widest, "x") == INT_MAX && !strcmp(pad, "    "));
    CHECK(fmt(pad, sizeof pad, wider, "x") == INT_MAX && !strcmp(pad, "x   "));
    CHECK(fmt(pad, sizeof pad, zeros, -1) == INT_MAX && !strcmp(pad, "-000"));
    CHECK(fmt(pad, sizeof pad, precise, "x") == 1 && !strcmp(pad, "x"));
    CHECK_FORMAT("%.3s %.s", "hello", "world");
}

static void test_hex(void)
{
    char hex[9];
    uint8_t bytes[] = {0, 0x12, 0xab, 0xff}, decoded[4];
    hex_encode(hex, bytes, sizeof bytes);
    CHECK_STR(hex, "0012abff");
    CHECK(hex_decode(decoded, "0012ABff", 8) == 0);
    CHECK(memcmp(bytes, decoded, sizeof bytes) == 0);
    CHECK(hex_decode(decoded, "0g", 2) < 0);
    CHECK(hex_decode(decoded, "0", 1) < 0);
}

static void test_log(void)
{
    int fds[2];
    CHECK(pipe(fds) == 0);
    int old_stderr = dup(2);
    CHECK(old_stderr >= 0);
    CHECK(dup2(fds[1], 2) == 2);
    close(fds[1]);
    log_printf("%s %d", "entry", 7);
    char large[LOG_LINE_MAX + 100];
    memset(large, 'x', sizeof large - 1);
    large[sizeof large - 1] = 0;
    log_printf("%s", large);
    CHECK(dup2(old_stderr, 2) == 2);
    close(old_stderr);
    char logged[LOG_LINE_MAX + 100];
    size_t count = 0;
    ssize_t got;
    while ((got = read(fds[0], logged + count, sizeof logged - count)) > 0)
        count += (size_t)got;
    close(fds[0]);
    CHECK(got == 0 && count == 8 + LOG_LINE_MAX); /* cut at LOG_LINE_MAX - 1, plus newline */
    CHECK(memcmp(logged, "entry 7\n", 8) == 0);
    for (size_t i = 8; i < 7 + LOG_LINE_MAX; i++)
        CHECK(logged[i] == 'x');
    CHECK(logged[7 + LOG_LINE_MAX] == '\n');
}

static void test_base64(void)
{
    /* base64.StdEncoding reference values. */
    uint8_t raw[16];
    size_t len;
    CHECK(base64_decode(raw, sizeof raw, "cHJvZmlsZS0zMmM2", 16, &len) == 0 && len == 12 &&
          !memcmp(raw, "profile-32c6", 12));
    CHECK(base64_decode(raw, sizeof raw, "YQ==", 4, &len) == 0 && len == 1 && raw[0] == 'a');
    CHECK(base64_decode(raw, sizeof raw, "YWI=", 4, &len) == 0 && len == 2 &&
          !memcmp(raw, "ab", 2));
    CHECK(base64_decode(raw, 1, "YWI=", 4, &len) == -1);
    CHECK(base64_decode(raw, sizeof raw, "Y=Q=", 4, &len) == -1 &&
          base64_decode(raw, sizeof raw, "YQ=", 3, &len) == -1);
    /* The stream takes the same text in any pieces. */
    struct base64_stream stream;
    base64_stream_init(&stream, raw, sizeof raw);
    base64_stream_feed(&stream, "cHJvZmls", 8);
    base64_stream_feed(&stream, "", 0);
    base64_stream_feed(&stream, "ZS0zMmM", 7);
    base64_stream_feed(&stream, "2", 1);
    CHECK(!base64_stream_finish(&stream) && stream.len == 12 && !memcmp(raw, "profile-32c6", 12));
    base64_stream_init(&stream, raw, sizeof raw);
    base64_stream_feed(&stream, "YQ", 2);
    CHECK(base64_stream_finish(&stream) == -1); /* missing padding */
    base64_stream_feed(&stream, "=", 1);
    CHECK(base64_stream_finish(&stream) == -1); /* one '=' for two characters */
    base64_stream_feed(&stream, "=", 1);
    CHECK(!base64_stream_finish(&stream) && stream.len == 1 && raw[0] == 'a');
    base64_stream_feed(&stream, "Y", 1);
    CHECK(base64_stream_finish(&stream) == -1); /* data after padding */
}

static void test_time(void)
{
    /* time.RFC3339Nano reference values. */
    char t[48];
    fmt_time(t, sizeof t, -62135596800LL, 0, 0);
    CHECK_STR(t, "0001-01-01T00:00:00Z");
    fmt_time(t, sizeof t, 1794694698, 870549595, 0);
    CHECK_STR(t, "2026-11-14T22:18:18.870549595Z");
    fmt_time(t, sizeof t, 951782400, 500000000, -330);
    CHECK_STR(t, "2000-02-28T18:30:00.5-05:30");
    struct gotime parsed;
    CHECK(!gotime_parse(&parsed, LIT("2000-02-28T18:30:00.5-05:30")));
    CHECK(gotime_format(t, sizeof t, &parsed) == 27);
    CHECK_STR(t, "2000-02-28T18:30:00.5-05:30");
    CHECK(calendar_days(1970, 1, 1) == 0 && calendar_days(2000, 3, 1) == 11017);
    CHECK(calendar_days(0, 1, 1) == -719528 && calendar_days(1, 1, 1) == -719162);
    struct calendar_date leap = calendar_date_of(11016), first = calendar_date_of(-719528);
    CHECK(leap.year == 2000 && leap.month == 2 && leap.day == 29);
    CHECK(first.year == 0 && first.month == 1 && first.day == 1);
    CHECK(calendar_month_days(2024, 2) == 29 && calendar_month_days(1900, 2) == 28 &&
          calendar_month_days(2000, 2) == 29);
    CHECK(calendar_month_days(2023, 7) == 31 && calendar_month_days(2023, 8) == 31 &&
          calendar_month_days(2023, 9) == 30);
}

int main(void)
{
    compare_libc();
    test_hex();
    test_log();
    test_base64();
    test_time();
    return 0;
}
