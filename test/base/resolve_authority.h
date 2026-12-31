/* UDP authority for the resolver unit tests. */
#ifndef SUBSCALE_TEST_RESOLVE_AUTHORITY_H
#define SUBSCALE_TEST_RESOLVE_AUTHORITY_H

#include "../support/check.h"
#include "base/loop.h"
#include <string.h>
#include <sys/socket.h>

static struct loop_fd resolve_authority_dns, resolve_authority_silent, resolve_authority_dns6;
static unsigned resolve_authority_requests;
static const char *const *resolve_authority_search_names;
static unsigned resolve_authority_search_queries, resolve_authority_search_count,
    resolve_authority_search_code, resolve_authority_search_retries;

/* The named queries answered for one family only. Negative rcode means no reply. */
static const struct {
    const char *host;
    unsigned type;
    int rcode;
} resolve_authority_partial_failures[] = {
    {"partial4-servfail.test", 28, 2}, {"partial6-servfail.test", 1, 2},
    {"partial4-nxdomain.test", 28, 3}, {"partial6-nxdomain.test", 1, 3},
    {"partial4-timeout.test", 28, -1}, {"partial6-timeout.test", 1, -1},
};

static void resolve_authority_put16(unsigned char *p, unsigned n)
{
    p[0] = n >> 8;
    p[1] = n;
}
static size_t resolve_authority_name(unsigned char *p, const char *s)
{
    size_t n = 0;
    while (*s) {
        const char *dot = strchr(s, '.');
        size_t k = dot ? (size_t)(dot - s) : strlen(s);
        p[n++] = (unsigned char)k;
        memcpy(p + n, s, k);
        n += k;
        s += k;
        if (*s)
            s++;
    }
    p[n++] = 0;
    return n;
}
static size_t resolve_authority_record(unsigned char *p, const char *owner, unsigned type,
                                       const void *data, size_t len)
{
    size_t n;
    if (owner)
        n = resolve_authority_name(p, owner);
    else {
        p[0] = 0xc0;
        p[1] = 12;
        n = 2;
    }
    resolve_authority_put16(p + n, type);
    resolve_authority_put16(p + n + 2, 1);
    memset(p + n + 4, 0, 4);
    resolve_authority_put16(p + n + 8, (unsigned)len);
    memcpy(p + n + 10, data, len);
    return n + 10 + len;
}
static void resolve_authority_spoof_replies(const struct loop_fd *fd, const unsigned char *p,
                                            size_t n, const struct sockaddr *peer, socklen_t len)
{
    unsigned char bad[600];
    for (unsigned i = 0; i < 6; i++) {
        memset(bad, 0, sizeof bad);
        memcpy(bad, p, n);
        bad[2] |= 2;
        if (i < 2)
            bad[0] ^= 0x80;
        else if (i < 4)
            bad[13] = 'x';
        int source = i < 4 ? fd->fd : resolve_authority_silent.fd;
        size_t bytes = i % 2 ? sizeof bad : n;
        CHECK(sendto(source, bad, bytes, 0, peer, len) == (ssize_t)bytes);
    }
}

static size_t resolve_authority_answer_records(unsigned char *p, size_t n, const char *host,
                                               unsigned type)
{
    if (!strcmp(host, "absent.test"))
        p[3] |= 3;
    else if (!strcmp(host, "truncated.test"))
        p[2] |= 2;
    else if (!strcmp(host, "broken.test")) {
        resolve_authority_put16(p + 6, 1);
        p[n++] = 0xc0;
        p[n] = (unsigned char)n;
        n++;
    } else if (strcmp(host, "nodata.test") && (strcmp(host, "v4.test") || type == 1) &&
               (strcmp(host, "v6.test") || type == 28)) {
        unsigned char ip[16] = {192, 0, 2, 1};
        if (type == 28) {
            memset(ip, 0, sizeof ip);
            ip[0] = 0x20;
            ip[1] = 1;
            ip[2] = 0xd;
            ip[3] = 0xb8;
            ip[15] = 1;
        }
        int chain = !strcmp(host, "chain.test");
        resolve_authority_put16(p + 6, chain ? 3 : !strcmp(host, "many.test") ? 6 : 1);
        n += resolve_authority_record(p + n, chain ? "b.test" : NULL, type, ip, type == 1 ? 4 : 16);
        if (chain) {
            unsigned char wire[256];
            size_t k = resolve_authority_name(wire, "b.test");
            n += resolve_authority_record(p + n, "a.test", 5, wire, k);
            k = resolve_authority_name(wire, "a.test");
            n += resolve_authority_record(p + n, host, 5, wire, k);
        } else if (!strcmp(host, "many.test")) {
            for (unsigned i = 1; i < 6; i++) {
                ip[type == 1 ? 3 : 15] = (unsigned char)(i + 1);
                n += resolve_authority_record(p + n, NULL, type, ip, type == 1 ? 4 : 16);
            }
        } else if (!strcmp(host, "broken-after-address.test")) {
            resolve_authority_put16(p + 6, 2);
            p[n++] = 0xc0;
            p[n] = (unsigned char)n;
            n++;
        }
    }
    return n;
}

static void resolve_authority_serve(struct loop_fd *fd, uint32_t events)
{
    CHECK(events & EPOLLIN);
    unsigned char p[2048];
    struct sockaddr_storage peer;
    socklen_t len = sizeof peer;
    ssize_t got = recvfrom(fd->fd, p, sizeof p, 0, (struct sockaddr *)&peer, &len);
    CHECK(got >= 17);
    resolve_authority_requests++;
    if (fd == &resolve_authority_silent)
        return;
    char host[254];
    size_t off = 12, used = 0;
    while (p[off]) {
        unsigned k = p[off++];
        CHECK(k < 64 && off + k < (size_t)got);
        if (used)
            host[used++] = '.';
        memcpy(host + used, p + off, k);
        used += k;
        off += k;
    }
    host[used] = 0;
    off++;
    unsigned type = p[off] * 256u + p[off + 1];
    CHECK(off + 4 == (size_t)got);
    size_t n = (size_t)got;
    p[2] = 0x81;
    p[3] = 0x80;
    if (resolve_authority_search_names) {
        CHECK(resolve_authority_search_queries / 2 < resolve_authority_search_count);
        CHECK_STR(host, resolve_authority_search_names[resolve_authority_search_queries / 2]);
        CHECK(type == (resolve_authority_search_queries % 2 ? 28u : 1u));
        if (++resolve_authority_search_queries <= (resolve_authority_search_count - 1) * 2) {
            p[3] |= resolve_authority_search_code;
            /* SERVFAIL is retried twice per family before changing names. */
            if (resolve_authority_search_code == 2 && ++resolve_authority_search_retries % 2)
                resolve_authority_search_queries--;
            CHECK(sendto(fd->fd, p, n, 0, (struct sockaddr *)&peer, len) == (ssize_t)n);
            return;
        }
    }
    /* Exercise each failed family, including final retry exhaustion. */
    for (size_t i = 0; i <
         sizeof resolve_authority_partial_failures / sizeof resolve_authority_partial_failures[0];
         i++) {
        if (type != resolve_authority_partial_failures[i].type ||
            strcmp(host, resolve_authority_partial_failures[i].host))
            continue;
        int rcode = resolve_authority_partial_failures[i].rcode;
        if (rcode >= 0) {
            p[3] |= (unsigned char)rcode;
            CHECK(sendto(fd->fd, p, n, 0, (struct sockaddr *)&peer, len) == (ssize_t)n);
        }
        return;
    }
    CHECK((strcmp(host, "cached.test") && strncmp(host, "snapshot.", 9)) ||
          fd == &resolve_authority_dns);
    CHECK(strncmp(host, "newquery", 8) ||
          (!strcmp(host, "newquery.new") && fd == &resolve_authority_dns6));
    if (!strcmp(host, "snapshot.old") ||
        (!strcmp(host, "fallback6.test") && fd == &resolve_authority_dns)) {
        p[3] |= !strcmp(host, "snapshot.old") ? 3 : 2;
        CHECK(sendto(fd->fd, p, n, 0, (struct sockaddr *)&peer, len) == (ssize_t)n);
        return;
    }
    if (!strcmp(host, "spoof.test"))
        resolve_authority_spoof_replies(fd, p, n, (struct sockaddr *)&peer, len);
    n = resolve_authority_answer_records(p, n, host, type);
    CHECK(sendto(fd->fd, p, n, 0, (struct sockaddr *)&peer, len) == (ssize_t)n);
}
#endif
