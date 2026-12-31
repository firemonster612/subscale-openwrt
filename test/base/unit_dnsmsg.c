/* DNS name decoding: compression, the root, and every malformed-name rejection. */
#include "../support/check.h"
#include "base/dnsmsg.h"
#include "base/fmt.h"
#include "base/resolve_result.h"
#include <errno.h>
#include <string.h>

static int decode(const uint8_t *msg, size_t size, size_t start, char *out, size_t *end)
{
    *end = start;
    return dnsmsg_name(msg, size, end, out);
}

static void trailing_records(void)
{
    uint8_t msg[DNSMSG_QUERY_MAX + 32];
    struct dnsmsg_question q = {.id = 42, .type = 1, .name = "a"};
    size_t n = dnsmsg_query(msg, q.id, q.name, q.type);
    static const uint8_t rr[] = {0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 192, 0, 2, 1};
    msg[2] = 0x81;
    msg[7] = 1;
    memcpy(msg + n, rr, sizeof rr);
    n += sizeof rr;
    memcpy(msg + n, rr, sizeof rr);
    msg[n + sizeof rr - 1] = 2;
    for (unsigned section = 9; section <= 11; section += 2) {
        msg[section] = 1;
        for (size_t len = 0; len < sizeof rr; len++) {
            struct resolve_result r = {0};
            CHECK(dnsmsg_answer(msg, n + len, sizeof msg, &q, &r) == EPROTO);
        }
        struct resolve_result r = {0};
        CHECK(dnsmsg_answer(msg, n + sizeof rr, sizeof msg, &q, &r) == 0 && r.n4 == 1);
        msg[section] = 0;
    }
}

/* One question for "a", then one A record pointing back at it. */
static void records(void)
{
    static const uint8_t msg[] = {0,    1,   0x81, 0x80, 0, 1, 0, 1, 0,    0,    0, 0, /* header */
                                  1,    'a', 0,    0,    1, 0, 1, /* question */
                                  0xc0, 12,  0,    1,    0, 1, 0, 0, 0x0e, 0x10, 0, 4,
                                  192,  0,   2,    1};
    char owner[DNSMSG_NAME_MAX + 1];
    struct dnsmsg_record rr;
    size_t pos;
    CHECK(!dnsmsg_skip_questions(msg, sizeof msg, &pos) && pos == 19);
    CHECK(!dnsmsg_record(msg, sizeof msg, &pos, owner, &rr) && pos == sizeof msg);
    CHECK(!strcmp(owner, "a") && rr.type == DNSMSG_TYPE_A && rr.class == DNSMSG_CLASS_INET);
    CHECK(rr.ttl == 3600 && rr.data == 31 && rr.len == 4 && msg[rr.data] == 192);
    for (size_t size = 0; size < sizeof msg; size++) {
        pos = 19;
        CHECK(dnsmsg_skip_questions(msg, size, &pos) == (size < 19 ? -1 : 0));
        pos = 19;
        CHECK(size < 19 || dnsmsg_record(msg, size, &pos, owner, &rr) == -1);
    }
}

/* A query never puts an empty label, a label over 63 bytes or a name over 253 on the wire. */
static void query_names(void)
{
    uint8_t msg[DNSMSG_QUERY_MAX];
    char name[DNSMSG_NAME_MAX + 3];
    memset(name, 'a', DNSMSG_NAME_MAX + 1);
    for (int i = 63; i < DNSMSG_NAME_MAX; i += 64)
        name[i] = '.';
    name[DNSMSG_NAME_MAX] = 0;
    CHECK(dnsmsg_query(msg, 1, name, DNSMSG_TYPE_A) == DNSMSG_QUERY_MAX);
    memcpy(name + DNSMSG_NAME_MAX, ".", 2);
    CHECK(dnsmsg_query(msg, 1, name, DNSMSG_TYPE_A) == DNSMSG_QUERY_MAX);
    memcpy(name + DNSMSG_NAME_MAX, "a", 2);
    CHECK(dnsmsg_query(msg, 1, name, DNSMSG_TYPE_A) == 0);
    static const char *const bad[] = {".a", "a..b", "a..", "a.b.."};
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++)
        CHECK(dnsmsg_query(msg, 1, bad[i], DNSMSG_TYPE_A) == 0);
    memset(name, 'a', 64);
    name[64] = 0;
    CHECK(dnsmsg_query(msg, 1, name, DNSMSG_TYPE_A) == 0);
    name[63] = 0;
    CHECK(dnsmsg_query(msg, 1, name, DNSMSG_TYPE_A) == DNSMSG_HEADER + 1 + 63 + 1 + 4);
}

/* A reply to the longest name a query takes, 253 bytes plus the trailing dot, answers it:
 * the dot is not part of the name the answer follows. */
static void answer_dotted_max_name(void)
{
    uint8_t msg[DNSMSG_QUERY_MAX + 16];
    char name[DNSMSG_NAME_MAX + 2];
    memset(name, 'a', DNSMSG_NAME_MAX);
    for (int i = 63; i < DNSMSG_NAME_MAX; i += 64)
        name[i] = '.';
    memcpy(name + DNSMSG_NAME_MAX, ".", 2);
    const struct dnsmsg_question q = {7, DNSMSG_TYPE_A, name};
    size_t n = dnsmsg_query(msg, q.id, q.name, q.type);
    CHECK(n == DNSMSG_QUERY_MAX);
    static const uint8_t rr[] = {0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 192, 0, 2, 1};
    msg[2] |= 0x80;
    msg[7] = 1;
    memcpy(msg + n, rr, sizeof rr);
    struct resolve_result r = {0};
    CHECK(dnsmsg_answer(msg, n + sizeof rr, sizeof msg, &q, &r) == 0 && r.n4 == 1);
}

int main(void)
{
    char out[DNSMSG_NAME_MAX + 1];
    size_t end;
    /* "www.example" at 0, then "mail" + pointer to "example" at 4. */
    static const uint8_t msg[] = {3,   'w', 'w', 'w', 7,   'e', 'x', 'a', 'm',  'p',
                                  'l', 'e', 0,   4,   'm', 'a', 'i', 'l', 0xc0, 4};
    CHECK(!decode(msg, sizeof msg, 0, out, &end) && !strcmp(out, "www.example") && end == 13);
    CHECK(!decode(msg, sizeof msg, 13, out, &end) && !strcmp(out, "mail.example") && end == 20);
    static const uint8_t root[] = {0};
    CHECK(!decode(root, 1, 0, out, &end) && !strcmp(out, "") && end == 1);

    /* Forward pointers decode, as in Go; loops run out of pointers or length. */
    static const uint8_t forward[] = {0xc0, 2, 1, 'a', 0};
    CHECK(!decode(forward, sizeof forward, 0, out, &end) && !strcmp(out, "a") && end == 2);
    static const uint8_t self[] = {0xc0, 0}, beyond[] = {0xc0, 2};
    CHECK(decode(self, sizeof self, 0, out, &end) && decode(beyond, sizeof beyond, 0, out, &end));
    static const uint8_t loop[] = {0, 1, 'a', 0xc0, 1};
    CHECK(decode(loop, sizeof loop, 1, out, &end));

    static const uint8_t truncated[] = {3, 'w', 'w'}, cut_pointer[] = {0xc0};
    CHECK(decode(truncated, sizeof truncated, 0, out, &end));
    CHECK(decode(cut_pointer, sizeof cut_pointer, 0, out, &end));
    static const uint8_t nul[] = {1, 0, 0}, dot[] = {1, '.', 0}, long_label[] = {64};
    CHECK(decode(nul, sizeof nul, 0, out, &end) && decode(dot, sizeof dot, 0, out, &end));
    CHECK(decode(long_label, sizeof long_label, 0, out, &end));

    /* 63+1+63+1+63+1+61 = 253 characters fit; one more label byte does not. */
    uint8_t big[256] = {0};
    size_t n = 0;
    for (unsigned label = 0; label < 4; label++) {
        unsigned len = label < 3 ? 63 : 61;
        big[n++] = (uint8_t)len;
        memset(big + n, 'a', len);
        n += len;
    }
    big[n++] = 0;
    CHECK(!decode(big, n, 0, out, &end) && strlen(out) == DNSMSG_NAME_MAX && end == n);
    big[n - 63] = 62;
    big[n - 1] = 'a';
    big[n++] = 0;
    CHECK(decode(big, n, 0, out, &end));
    trailing_records();
    records();
    query_names();
    answer_dotted_max_name();
    return 0;
}
