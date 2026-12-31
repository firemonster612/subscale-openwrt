/* The firewall runner drains both streams and maps child exit and spawn failures. */
#include "../support/check.h"
#include "base/loop.h"
#include "os/netfilter_internal.h"
#include <errno.h>
#include <string.h>

static void line(const char *text, bool stderr_line, void *ctx)
{
    unsigned *seen = ctx;
    unsigned bit = stderr_line ? 2 : 1;
    CHECK(!(*seen & bit));
    CHECK_STR(text, stderr_line ? "stderr" : "stdout");
    *seen |= bit;
}
int main(void)
{
    CHECK(!loop_init());
    unsigned seen = 0;
    const char *const output[] = {
        "/bin/sh", "-c",
        "printf 'stdout\\n'; printf stderr >&2; exec 1>&- 2>&-; sleep 0.02; exit 7", NULL};
    CHECK(netfilter_exec(output, line, &seen) == 7 && seen == 3);
    const char *const killed[] = {"/bin/sh", "-c", "kill -9 $$", NULL};
    CHECK(netfilter_exec(killed, NULL, NULL) == -EINTR);
    const char *const missing[] = {"/proc/self/not-a-firewall-tool", NULL};
    CHECK(netfilter_exec(missing, NULL, NULL) == -ENOENT);
    const char *const nonexecutable[] = {"/proc/self/status", NULL};
    CHECK(netfilter_exec(nonexecutable, NULL, NULL) == -EACCES);
    const char *const exit_127[] = {"/bin/sh", "-c", "exit 127", NULL};
    const char *const exit_126[] = {"/bin/sh", "-c", "exit 126", NULL};
    CHECK(netfilter_exec(exit_127, NULL, NULL) == -ENOENT);
    CHECK(netfilter_exec(exit_126, NULL, NULL) == -EACCES);
    return 0;
}
