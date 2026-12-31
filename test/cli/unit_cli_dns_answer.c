/* dns query decodes wire records into their printable answer fields. */
#include "../support/check.h"
#include "base/dnsmsg.h"
#include "cli/cli_dns.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static char text[CLI_DNS_RECORD_MAX];

/* A response to "a.b" with the answers' bytes after the question; ancount answers. */
static size_t message(uint8_t *out, unsigned rcode, unsigned ancount, const uint8_t *answers,
                      size_t n)
{
    static const uint8_t question[] = {1, 'a', 1, 'b', 0, 0, 1, 0, 1};
    const uint8_t header[12] = {0, 1, 0x81, (uint8_t)rcode, 0, 1, 0, (uint8_t)ancount, 0, 0, 0, 0};
    memcpy(out, header, sizeof header);
    memcpy(out + sizeof header, question, sizeof question);
    if (n)
        memcpy(out + sizeof header + sizeof question, answers, n);
    return sizeof header + sizeof question + n;
}

/* Each answer: owner (a pointer to the question's name), type, class, TTL 60, data length
 * and data. */
static void each_kind(void)
{
    static const char rrs[] =
        "\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x64\x40\x00\x01" /* A */
        "\xc0\x0c\x00\x1c\x00\x01\x00\x00\x00\x3c\x00\x10\xfd\x7a\x11\x5c"
        "\xa1\xe0\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01" /* AAAA */
        "\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x3c\x00\x05\x01\x63\x01\x64"
        "\x00" /* CNAME */
        "\xc0\x0c\x00\x0f\x00\x01\x00\x00\x00\x3c\x00\x05\x00\x0a\x01\x6d"
        "\x00" /* MX */
        "\xc0\x0c\x00\x21\x00\x01\x00\x00\x00\x3c\x00\x09\x00\x01\x00\x02"
        "\x00\x03\x01\x73\x00" /* SRV */
        "\xc0\x0c\x00\x10\x00\x01\x00\x00\x00\x3c\x00\x07\x02\x68\x69\x03"
        "\x61\x22\x62" /* TXT */
        "\xc0\x0c\x00\x06\x00\x01\x00\x00\x00\x3c\x00\x1a\x01\x6e\x00\x01"
        "\x68\x00\x00\x00\x00\x01\x00\x00\x00\x02\x00\x00\x00\x03\x00\x00"
        "\x00\x04\x00\x00\x00\x05" /* SOA */
        "\xc0\x0c\x00\x29\x02\x00\x00\x00\x00\x3c\x00\x06\x00\x0a\x00\x02"
        "\x01\x02"                                             /* OPT */
        "\xc0\x0c\x00\x0d\x00\x01\x00\x00\x00\x3c\x00\x01\x01" /* HINFO, kept raw */
        "\xc0\x0c\x00\x63\x00\x01\x00\x00\x00\x3c\x00\x02\x07\x08" /* type 99 */;
    static const struct {
        const char *type, *body;
    } expected[] = {
        {"TypeA", "100.64.0.1"},
        {"TypeAAAA", "fd7a:115c:a1e0::1"},
        {"TypeCNAME", "c.d."},
        {"TypeMX", "m. (Priority=10)"},
        {"TypeSRV", "Target=s., Port=3, Priority=1, Weight=2"},
        {"TypeTXT", "[\"hi\" \"a\\\"b\"]"},
        {"TypeSOA",
         "dnsmessage.SOAResource{NS: dnsmessage.MustNewName(\"n.\"), MBox: "
         "dnsmessage.MustNewName(\"h.\"), Serial: 1, Refresh: 2, Retry: 3, Expire: 4, MinTTL: 5}"},
        {"TypeOPT",
         "dnsmessage.OPTResource{Options: []dnsmessage.Option{dnsmessage.Option{Code: 10, Data: "
         "[]byte{1, 2}}}}"},
        {"TypeHINFO", "dnsmessage.UnknownResource{Type: dnsmessage.TypeHINFO, Data: []byte{1}}"},
        {"99", "dnsmessage.UnknownResource{Type: 99, Data: []byte{7, 8}}"},
    };
    uint8_t wire[512];
    size_t count = sizeof expected / sizeof expected[0];
    struct cli_dns_result r = {.wire = wire,
                               .body = text,
                               .len =
                                   message(wire, 0, count, (const uint8_t *)rrs, sizeof rrs - 1)};
    size_t pos;
    CHECK(!dnsmsg_skip_questions(wire, r.len, &pos));
    for (size_t i = 0; i < count; i++) {
        struct cli_dns_answer a;
        CHECK(!cli_dns_answer_read(&r, &pos, &a));
        CHECK_STR(a.name, "a.b.");
        CHECK_INT(a.ttl, 60);
        CHECK_STR(a.class, i == 7 ? "512" : "ClassINET");
        CHECK_STR(a.type, expected[i].type);
        CHECK_STR(a.body, expected[i].body);
    }
    CHECK_INT(pos, r.len);
}

static void short_record(void)
{
    static const char rrs[] = "\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x03\x64\x40\x00";
    uint8_t wire[64];
    struct cli_dns_result r = {.wire = wire,
                               .body = text,
                               .len = message(wire, 0, 1, (const uint8_t *)rrs, sizeof rrs - 1)};
    size_t pos;
    CHECK(!dnsmsg_skip_questions(wire, r.len, &pos));
    struct cli_dns_answer a;
    CHECK(cli_dns_answer_read(&r, &pos, &a));
}

int main(void)
{
    each_kind();
    short_record();
    return 0;
}
