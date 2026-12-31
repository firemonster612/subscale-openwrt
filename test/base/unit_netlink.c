/* The shared netlink buffer: an attribute that does not fit fails the whole request, and the
 * buffer is borrowed while a reply is visited, so a nested request aborts. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "base/fmt.h"
#include "base/netlink.h"
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

enum {
    NO_REPLY = 77 /* the child got no reply to visit */
};

static int nested_request(struct nlmsghdr *h, void *ctx)
{
    (void)h;
    (void)ctx;
    netlink_message(RTM_GETLINK, NLM_F_DUMP, sizeof(struct ifinfomsg));
    return 0;
}

/* Fills the buffer up to its last word, which stays free, then overflows it with a nest and
 * an attribute. Nothing is sent (fd -1 is never used), and under ASan a write past the
 * buffer would stop the test. */
static void oversized_request(void)
{
    static const uint8_t value[4000];
    struct nlmsghdr *h = netlink_message(RTM_NEWLINK, NLM_F_ACK, sizeof(struct ifinfomsg));
    uint32_t seq = h->nlmsg_seq;
    netlink_attr(1, value, sizeof value);
    netlink_attr(2, value, sizeof value);
    netlink_attr(3, value, NETLINK_DATAGRAM_MAX - 4 - h->nlmsg_len - RTA_LENGTH(0));
    CHECK(h->nlmsg_len == NETLINK_DATAGRAM_MAX - 4);
    size_t nest = netlink_nest(4);
    netlink_attr(5, value, sizeof value);
    netlink_end(nest);
    struct netlink_batch batch = {0};
    CHECK(!netlink_request());
    CHECK(netlink_exchange(-1, NULL, NULL) == EMSGSIZE);
    CHECK(netlink_batch_add(&batch) == EMSGSIZE && !batch.size);
    /* A new request starts clean, numbered after the failed one. */
    h = netlink_message(RTM_NEWLINK, NLM_F_ACK, sizeof(struct ifinfomsg));
    CHECK(h->nlmsg_seq == seq + 1);
    netlink_attr(1, value, 4);
    CHECK(!netlink_batch_add(&batch) && batch.size == h->nlmsg_len);
}

int main(void)
{
    oversized_request();
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        /* The abort is expected: leave no core file behind. */
        (void)setrlimit(RLIMIT_CORE, &(struct rlimit){0, 0});
        netlink_dump(RTM_GETLINK, sizeof(struct ifinfomsg), nested_request, NULL);
        _exit(NO_REPLY);
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid);
    if (WIFEXITED(status) && WEXITSTATUS(status) == NO_REPLY) {
        fd_printf(2, "SKIP unit_netlink: the link dump returned no link (an emulator)\n");
        return NO_REPLY;
    }
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT);
    return 0;
}
