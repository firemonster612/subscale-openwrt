/* A sender's partials list in one pass over the inbox, yielding every TAILDROP_PARTIALS_SCAN
 * entries and sorted within each batch; an id control could send with a dot lists nothing. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/scratch.h"
#include "../support/wrap.h"
#include "base/fmt.h"
#include "taildrop/taildrop.h"
#include <dirent.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

static unsigned readdirs;
struct dirent *__real_readdir(DIR *dir);
struct dirent *__wrap_readdir(DIR *dir)
{
    readdirs++;
    return __real_readdir(dir);
}
WRAP_STUB(readdir);

static char inbox[SCRATCH_PATH_MAX];

static void create(const char *name)
{
    char path[SCRATCH_PATH_MAX + TAILDROP_NAME_SIZE];
    fmt(path, sizeof path, "%s/%s", inbox, name);
    int fd = open(path, O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
    CHECK(fd >= 0 && !close(fd));
}
static void remove_file(const char *name)
{
    char path[SCRATCH_PATH_MAX + TAILDROP_NAME_SIZE];
    fmt(path, sizeof path, "%s/%s", inbox, name);
    CHECK(!unlink(path));
}
/* Names of one small sender's partials come out sorted, as the reference's do. */
static void sorted(void)
{
    static const char *const files[] = {"c.n.partial", "a.n.partial", "d.x.n.partial",
                                        "b.n.partial", "z.m.partial", "waiting.txt"};
    for (unsigned i = 0; i < sizeof files / sizeof *files; i++)
        create(files[i]);
    static const char *const want[] = {"a.n.partial", "b.n.partial", "c.n.partial",
                                       "d.x.n.partial"};
    struct taildrop_partials l;
    const char *name;
    taildrop_partials_open(&l, "n");
    for (unsigned i = 0; i < sizeof want / sizeof *want; i++) {
        enum taildrop_listed listed;
        while ((listed = taildrop_partials_next(&l, &name)) == TAILDROP_LIST_PENDING)
            ;
        CHECK(listed == TAILDROP_LIST_ENTRY && !strcmp(name, want[i]));
    }
    CHECK(taildrop_partials_next(&l, &name) == TAILDROP_LIST_END);
    /* "x.n" would end the partial of n's file "d.x". */
    taildrop_partials_open(&l, "x.n");
    CHECK(taildrop_partials_next(&l, &name) == TAILDROP_LIST_END);
    char long_id[TAILDROP_SUFFIX_SIZE + 1];
    memset(long_id, 'n', sizeof long_id - 1);
    long_id[sizeof long_id - 1] = 0;
    taildrop_partials_open(&l, long_id);
    CHECK(taildrop_partials_next(&l, &name) == TAILDROP_LIST_END);
    for (unsigned i = 0; i < sizeof files / sizeof *files; i++)
        remove_file(files[i]);
}
/* Listing N of ALL partials reads each entry once, and no call reads more than one scan batch.
 * A batch holds more than 16 of these names; at one match in four that spans more than a scan
 * batch on average, so some call pauses whatever order the filesystem lists them in. */
static void one_pass(void)
{
    enum {
        N = 1000,
        ALL = 4 * N
    };
    static const char *const others[] = {"nOTHER1", "nOTHER2", "nOTHER3"};
    char name[TAILDROP_NAME_SIZE];
    for (unsigned i = 0; i < ALL; i++) {
        fmt(name, sizeof name, "f%06u.%s.partial", i / 4, i % 4 ? others[i % 4 - 1] : "nPEER");
        create(name);
    }
    struct taildrop_partials l;
    const char *listed_name;
    unsigned entries = 0, pauses = 0, most = 0;
    readdirs = 0;
    taildrop_partials_open(&l, "nPEER");
    for (;;) {
        unsigned before = readdirs;
        enum taildrop_listed listed = taildrop_partials_next(&l, &listed_name);
        if (readdirs - before > most)
            most = readdirs - before;
        if (listed == TAILDROP_LIST_END)
            break;
        CHECK(listed == TAILDROP_LIST_ENTRY || listed == TAILDROP_LIST_PENDING);
        entries += listed == TAILDROP_LIST_ENTRY;
        pauses += listed == TAILDROP_LIST_PENDING;
    }
    fd_printf(2, "%u partials: %u readdir calls, %u pauses, at most %u in one call\n", N, readdirs,
              pauses, most);
    CHECK(entries == N);
    CHECK(readdirs <= ALL + 3); /* each entry, "." and "..", and the end */
    CHECK(most <= TAILDROP_PARTIALS_SCAN && pauses);
    for (unsigned i = 0; i < ALL; i++) {
        fmt(name, sizeof name, "f%06u.%s.partial", i / 4, i % 4 ? others[i % 4 - 1] : "nPEER");
        remove_file(name);
    }
}
int main(void)
{
    char dir[SCRATCH_PATH_MAX];
    scratch_dir(dir, sizeof dir, "taildrop-list");
    taildrop_init(dir, "");
    taildrop_reconfig(7, "a@example.com");
    fmt(inbox, sizeof inbox, "%s/files/a-example.com-uid-7", dir);
    sorted();
    one_pass();
    taildrop_reconfig(0, "");
    CHECK(!rmdir(inbox));
    fmt(inbox, sizeof inbox, "%s/files", dir);
    CHECK(!rmdir(inbox) && !rmdir(dir));
    return 0;
}
