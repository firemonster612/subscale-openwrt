/* Prove reference filename rules and interrupted/resumed inbox writes. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/scratch.h"
#include "base/fmt.h"
#include "base/url.h"
#include "taildrop/taildrop.h"
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

static void names(void)
{
    static const char *const invalid[] = {"",     ".",   "..",    "../a",      "a/b",
                                          "a\\b", " a",  "a ",    "a.partial", "a.deleted",
                                          "a:b",  "a\n", "a\177", "\xc0\x80"};
    for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; i++)
        CHECK(taildrop_name(invalid[i]) == TAILDROP_INVALID_NAME);
    CHECK(!taildrop_name("a?.txt"));
    CHECK(!taildrop_name("caf\xc3\xa9.txt"));
    CHECK(!taildrop_name("\xf0\x9f\x90\xb1.txt"));
    CHECK(taildrop_name("\xee\x80\x80.txt") == TAILDROP_INVALID_NAME);
    CHECK(taildrop_name("\xc2\xad.txt") == TAILDROP_INVALID_NAME);
    CHECK(taildrop_name("\xc2\xa0.txt") == TAILDROP_INVALID_NAME);
    char name[256];
    CHECK(!url_unescape(name, sizeof name, "hello%20world+%3F"));
    CHECK_STR(name, "hello world+?");
    CHECK(url_unescape(name, sizeof name, "a%00b"));
    CHECK(!taildrop_next_name(name, sizeof name, "a.tar.gz"));
    CHECK_STR(name, "a (1).tar.gz");
    CHECK(!taildrop_next_name(name, sizeof name, "a (1).tar.gz"));
    CHECK_STR(name, "a (2).tar.gz");
    CHECK(!taildrop_next_name(name, sizeof name, "a.a1234"));
    CHECK_STR(name, "a.a1234 (1)");
    CHECK(!taildrop_next_name(name, sizeof name, "a (18446744073709551616).txt"));
    CHECK_STR(name, "a (0).txt");
}
static void finish(struct taildrop_upload *u)
{
    enum taildrop_result rc;
    do {
        rc = taildrop_finish(u);
    } while (rc == TAILDROP_PENDING);
    CHECK(!rc);
}
static void interrupted_limits(const char *dir)
{
    struct taildrop_upload *a, *b, *c;
    CHECK(!taildrop_begin(&a, "one", "limit.txt", 0, -1));
    /* One sender holds one slot at most, leaving the other to another sender. */
    CHECK(taildrop_begin(&c, "one", "second.txt", 0, -1) == TAILDROP_BUSY);
    CHECK(!taildrop_begin(&b, "two", "limit.txt", 0, -1));
    CHECK(taildrop_begin(&c, "three", "limit.txt", 0, -1) == TAILDROP_BUSY);
    taildrop_abort(b);
    struct rlimit saved, limit;
    CHECK(!getrlimit(RLIMIT_FSIZE, &saved));
    limit = saved;
    limit.rlim_cur = 0;
    CHECK(signal(SIGXFSZ, SIG_IGN) != SIG_ERR);
    CHECK(!setrlimit(RLIMIT_FSIZE, &limit));
    CHECK(taildrop_write(a, (const uint8_t *)"disk error", 10) == TAILDROP_IO);
    taildrop_abort(a);
    CHECK(!setrlimit(RLIMIT_FSIZE, &saved));
    int fd;
    int64_t size;
    char error[TAILDROP_ERROR_SIZE];
    CHECK(taildrop_open("limit.txt", &fd, &size, error) == TAILDROP_IO && fd < 0);
    size_t n = strlen(error);
    CHECK(!strncmp(error, "open redacted.", 14) && n > 27 &&
          !strcmp(error + n - 27, ": no such file or directory"));
    CHECK(taildrop_delete("../escape", error) == TAILDROP_IO);
    CHECK(!strcmp(error, "invalid filename"));
    char path[1024];
    for (unsigned i = 0; i < 2; i++) {
        fmt(path, sizeof path, "%s/files/a-example.com-uid-7/limit.txt.%s.partial", dir,
            i ? "two" : "one");
        CHECK(!unlink(path));
    }
}
static void upload(const char *name, const char *data)
{
    struct taildrop_upload *u;
    CHECK(!taildrop_begin(&u, "sender", name, 0, -1));
    CHECK(!taildrop_write(u, (const uint8_t *)data, strlen(data)));
    finish(u);
}

static void shorter_retry(void)
{
    struct taildrop_upload *u;
    uint8_t stale[100] = {0};
    CHECK(!taildrop_begin(&u, "sender", "short.txt", 0, -1));
    CHECK(!taildrop_write(u, stale, sizeof stale));
    taildrop_abort(u);
    upload("short.txt", "x");
    char error[TAILDROP_ERROR_SIZE], bytes[2];
    int fd;
    int64_t size;
    CHECK(!taildrop_open("short.txt", &fd, &size, error));
    CHECK(size == 1 && read(fd, bytes, sizeof bytes) == 1 && bytes[0] == 'x');
    CHECK(!close(fd));
    CHECK(!taildrop_delete("short.txt", error));
}
/* Waiting files list in name order, as the reference's /localapi/v0/files/ does, without the
 * partials of interrupted uploads; a sender's own listing shows only its partials. */
static void listing_order(const char *dir)
{
    char error[TAILDROP_ERROR_SIZE];
    upload("b.txt", "b");
    upload("a.txt", "aa");
    upload("c.txt", "ccc");
    struct taildrop_upload *u;
    CHECK(!taildrop_begin(&u, "sender", "0.txt", 0, -1));
    CHECK(!taildrop_write(u, (const uint8_t *)"part", 4));
    taildrop_abort(u);
    static const struct {
        const char *name;
        int64_t size;
    } want[] = {{"a.txt", 2}, {"b.txt", 1}, {"c.txt", 3}};
    char cursor[TAILDROP_NAME_SIZE] = "";
    int64_t size;
    for (size_t i = 0; i < sizeof want / sizeof want[0]; i++) {
        CHECK(taildrop_list(cursor, &size) == TAILDROP_LIST_ENTRY);
        CHECK(!strcmp(cursor, want[i].name) && size == want[i].size);
    }
    CHECK(taildrop_list(cursor, &size) == TAILDROP_LIST_END);
    struct taildrop_partials partials;
    const char *name;
    taildrop_partials_open(&partials, "sender");
    CHECK(taildrop_partials_next(&partials, &name) == TAILDROP_LIST_ENTRY);
    CHECK(!strcmp(name, "0.txt.sender.partial"));
    CHECK(taildrop_partials_next(&partials, &name) == TAILDROP_LIST_END);
    taildrop_partials_open(&partials, "other");
    CHECK(taildrop_partials_next(&partials, &name) == TAILDROP_LIST_END);
    for (size_t i = 0; i < sizeof want / sizeof want[0]; i++)
        CHECK(!taildrop_delete(want[i].name, error));
    char path[1024];
    fmt(path, sizeof path, "%s/files/a-example.com-uid-7/0.txt.sender.partial", dir);
    CHECK(!unlink(path));
}
/* An interrupted upload resumes at the end of its partial, as the reference's PUT with
 * Range: bytes=<partial size>- does, across more than one write buffer. */
static void resume_at_partial_end(void)
{
    char error[TAILDROP_ERROR_SIZE];
    static uint8_t data[3 * TAILDROP_BUFFER_SIZE];
    memset(data, 'r', sizeof data);
    struct taildrop_upload *u;
    CHECK(!taildrop_begin(&u, "sender", "long.txt", 0, -1));
    CHECK(!taildrop_write(u, data, sizeof data));
    taildrop_abort(u);
    int fd;
    CHECK(!taildrop_partial("sender", "long.txt", &fd));
    struct stat st;
    CHECK(fd >= 0 && !fstat(fd, &st) && st.st_size == sizeof data && !close(fd));
    CHECK(!taildrop_begin(&u, "sender", "long.txt", sizeof data, -1));
    CHECK(!taildrop_write(u, (const uint8_t *)"end", 3));
    finish(u);
    int64_t size;
    CHECK(!taildrop_open("long.txt", &fd, &size, error) && fd >= 0 && size == sizeof data + 3);
    char tail[4] = "";
    CHECK(pread(fd, tail, 3, sizeof data) == 3 && !strcmp(tail, "end") && !close(fd));
    CHECK(taildrop_partial("sender", "long.txt", &fd) == TAILDROP_NOT_FOUND);
    CHECK(!taildrop_delete("long.txt", error));
}
/* A finished upload's handle is released: it takes no more bytes. */
static void write_after_finish(void)
{
    char error[TAILDROP_ERROR_SIZE];
    struct taildrop_upload *u;
    CHECK(!taildrop_begin(&u, "sender", "done.txt", 0, -1));
    CHECK(!taildrop_write(u, (const uint8_t *)"done", 4));
    finish(u);
    CHECK(taildrop_write(u, (const uint8_t *)"late", 4) == TAILDROP_IO);
    int64_t size;
    int fd;
    CHECK(!taildrop_open("done.txt", &fd, &size, error) && fd >= 0 && size == 4 && !close(fd));
    CHECK(!taildrop_delete("done.txt", error));
}
/* A released handle takes no more bytes, even once its descriptors' numbers are reused. */
static void late_write(struct taildrop_upload *u, const char *dir)
{
    char path[1024];
    fmt(path, sizeof path, "%s/reused", dir);
    int a = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600), b = open(path, O_RDWR | O_CLOEXEC);
    CHECK(a >= 0 && b >= 0);
    CHECK(taildrop_write(u, (const uint8_t *)"late", 4) == TAILDROP_IO);
    struct stat st;
    CHECK(!fstat(a, &st) && !st.st_size);
    close(a);
    close(b);
    CHECK(!unlink(path));
}
int main(void)
{
    names();
    char dir[768], path[1024];
    scratch_dir(dir, sizeof dir, "taildrop-unit");
    taildrop_init(dir, "");
    taildrop_reconfig(7, "a@example.com");
    interrupted_limits(dir);
    shorter_retry();
    listing_order(dir);
    resume_at_partial_end();
    write_after_finish();
    struct taildrop_upload *u, *v;
    CHECK(!taildrop_begin(&u, "sender", "resume.txt", 0, -1));
    CHECK(!taildrop_write(u, (const uint8_t *)"abcdef", 6));
    CHECK(taildrop_begin(&v, "sender", "resume.txt", 0, -1) == TAILDROP_CONFLICT);
    taildrop_abort(u);
    late_write(u, dir);
    int fd;
    int64_t size;
    char error[TAILDROP_ERROR_SIZE];
    CHECK(taildrop_open("resume.txt", &fd, &size, error) == TAILDROP_IO);
    CHECK(taildrop_begin(&u, "sender", "resume.txt", 7, -1) == TAILDROP_IO);
    CHECK(!taildrop_begin(&u, "sender", "resume.txt", 3, -1));
    CHECK(!taildrop_write(u, (const uint8_t *)"XYZ", 3));
    finish(u);
    CHECK(!taildrop_open("resume.txt", &fd, &size, error) && fd >= 0 && size == 6);
    char bytes[16] = "";
    CHECK(read(fd, bytes, sizeof bytes) == 6);
    close(fd);
    CHECK(!memcmp(bytes, "abcXYZ", 6));
    CHECK(taildrop_partial("sender", "resume.txt", &fd) == TAILDROP_NOT_FOUND);
    CHECK(!taildrop_begin(&u, "sender", "resume.txt", 0, -1));
    CHECK(!taildrop_write(u, (const uint8_t *)"abcXYZ", 6));
    finish(u);
    char cursor[TAILDROP_NAME_SIZE] = "";
    CHECK(taildrop_list(cursor, &size) == TAILDROP_LIST_ENTRY && !strcmp(cursor, "resume.txt"));
    CHECK(taildrop_list(cursor, &size) == TAILDROP_LIST_END);
    CHECK(!taildrop_begin(&u, "sender", "resume.txt", 0, -1));
    CHECK(!taildrop_write(u, (const uint8_t *)"other", 5));
    finish(u);
    CHECK(!taildrop_delete("resume.txt", error));
    CHECK(!taildrop_delete("resume (1).txt", error));
    taildrop_reconfig(0, "");
    fmt(path, sizeof path, "%s/files/a-example.com-uid-7", dir);
    struct stat st;
    CHECK(!stat(path, &st) && (st.st_mode & 0777) == 0700);
    CHECK(!rmdir(path));
    fmt(path, sizeof path, "%s/files", dir);
    CHECK(!rmdir(path));
    /* A file in the inbox's way leaves Taildrop without storage. */
    fmt(path, sizeof path, "%s/files", dir);
    fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    CHECK(fd >= 0 && !close(fd));
    taildrop_reconfig(7, "a@example.com");
    CHECK(taildrop_begin(&u, "sender", "resume.txt", 0, -1) == TAILDROP_NO_STORAGE);
    CHECK(!unlink(path));
    taildrop_reconfig(0, "");
    CHECK(!rmdir(dir));
    return 0;
}
