/* Remove the nf_tables chains and tables an earlier daemon left, logging as the reference's
 * NfTablesCleanUp does. Ported from Tailscale util/linuxfw/nftables_runner.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/log.h"
#include "base/netlink.h"
#include "os/netfilter_internal.h"
#include "os/netfilter_nft_internal.h"
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* Flush chain c and delete it in one transaction. */
static int flush_and_delete(unsigned family, enum netfilter_chain c)
{
    struct netlink_batch batch;
    netfilter_nft_begin(&batch);
    int error = netfilter_nft_teardown(family, c, NETFILTER_FLUSH);
    if (!error)
        error = netfilter_nft_teardown(family, c, NETFILTER_DELETE);
    return netfilter_nft_commit(error);
}

/* Chain c's built-in parent, hooked as the reference creates it. */
/* The filter, nat, ts-filter and ts-nat tables in the kernel's list order, which the
 * reference's cleanup and its log follow. One of each per address family is all a host has. */
enum {
    CLEANUP_TABLES = 16
};
struct cleanup {
    struct {
        uint8_t family, name;
    } tables[CLEANUP_TABLES];
    unsigned n;
};
enum {
    FLUSH_ERROR_MAX = 96
};
static const char *const cleanup_names[] = {"filter", "nat", "ts-filter", "ts-nat"};

static int cleanup_table(struct nlmsghdr *h, void *ctx)
{
    struct cleanup *found = ctx;
    if (h->nlmsg_type != NFT_TYPE(NFT_MSG_NEWTABLE) || h->nlmsg_len < NLMSG_LENGTH(4) ||
        found->n == CLEANUP_TABLES)
        return 0;
    const uint8_t *data = NLMSG_DATA(h);
    const struct rtattr *name =
        netfilter_nft_encode_attr(data + 4, h->nlmsg_len - NLMSG_LENGTH(4), NFTA_TABLE_NAME);
    if (!name)
        return 0;
    for (unsigned i = 0; i < 4; i++)
        if (RTA_PAYLOAD(name) == strlen(cleanup_names[i]) + 1 &&
            memcmp(RTA_DATA(name), cleanup_names[i], strlen(cleanup_names[i]) + 1) == 0) {
            found->tables[found->n].family = data[0];
            found->tables[found->n++].name = (uint8_t)i;
        }
    return 0;
}

/* google/nftables' Flush error around mdlayher/netlink's, written to out: permission and buffer
 * errors, which the kernel reports only once, come back alone, and the rest under
 * "conn.Receive". */
static const char *flush_error(char out[FLUSH_ERROR_MAX], int error)
{
    bool alone = error == EPERM || error == EACCES || error == ENOBUFS;
    fmt(out, FLUSH_ERROR_MAX, "%snetlink receive: %s",
        alone ? "" : "conn.Receive: ", go_errno_text(error));
    return out;
}

/* Remove a jump and the chain it targets, logging as the reference's cleanupChain does. */
static void cleanup_chain(unsigned family, enum netfilter_chain c)
{
    struct netfilter_nft_rule r = {.family = family, .kind = netfilter_nft_hook(c)};
    (void)netfilter_nft_rule(&r, NFT_DELETE);
    int error = flush_and_delete(family, c);
    char text[FLUSH_ERROR_MAX];
    if (error != ENOENT)
        log_printf("cleanup: delete and flush chain %s: %s", netfilter_chains[c].name,
                   error ? flush_error(text, error) : "%!s(<nil>)");
}

/* NfTablesCleanUp's table listing: a failure leaves nothing to clean, as in the reference. */
static int cleanup_list(struct cleanup *found)
{
    int fd;
    int error = netlink_open_protocol(NETLINK_NETFILTER, &fd);
    if (error) {
        log_printf("cleanup: list tables: socket: %s", go_errno_text(error));
        return -1;
    }
    netfilter_nft_message(NFT_MSG_GETTABLE, NLM_F_DUMP, AF_UNSPEC, NULL);
    error = netlink_exchange(fd, cleanup_table, found);
    close(fd);
    if (error)
        log_printf("cleanup: list tables: netlink receive: %s", go_errno_text(error));
    return error ? -1 : 0;
}

void netfilter_nft_cleanup(void)
{
    /* Like the reference, list before mutating. Unsupported kernels must not
     * pay a receive timeout for each hypothetical table during iptables startup. */
    struct cleanup found = {0};
    if (cleanup_list(&found))
        return;
    for (unsigned i = 0; i < found.n; i++) {
        unsigned family = found.tables[i].family, name = found.tables[i].name;
        if (name == 0) {
            cleanup_chain(family, NETFILTER_INPUT);
            cleanup_chain(family, NETFILTER_FORWARD);
        } else if (name == 1) {
            cleanup_chain(family, NETFILTER_POSTROUTING);
        } else {
            /* Table names the reference used briefly in 1.48.0. */
            netfilter_nft_message(NFT_MSG_DELTABLE, NLM_F_ACK, family, cleanup_names[name]);
            int error = netfilter_nft_commit(0);
            char text[FLUSH_ERROR_MAX];
            if (error)
                log_printf("cleanup: flush delete table %s: %s", cleanup_names[name],
                           flush_error(text, error));
        }
    }
}
