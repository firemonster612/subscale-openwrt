/* The DNS record type names the dns query command and LocalAPI accept: the reference's
 * dnsmessage numbers both ways, and nothing for a type outside its list. */
#include "../support/check.h"
#include "base/dnsmsg.h"
#include "base/fmt.h"
#include <string.h>

int main(void)
{
    static const struct {
        unsigned number;
        const char *name;
    } known[] = {{1, "A"},     {2, "NS"},     {5, "CNAME"},  {6, "SOA"},  {11, "WKS"},
                 {12, "PTR"},  {13, "HINFO"}, {14, "MINFO"}, {15, "MX"},  {16, "TXT"},
                 {28, "AAAA"}, {33, "SRV"},   {41, "OPT"},   {255, "ALL"}};
    for (size_t i = 0; i < sizeof known / sizeof known[0]; i++) {
        CHECK_STR(dnsmsg_type_name(known[i].number), known[i].name);
        CHECK(dnsmsg_type_parse(known[i].name) == known[i].number);
    }
    CHECK(!dnsmsg_type_name(0) && !dnsmsg_type_name(252) && !dnsmsg_type_name(65));
    CHECK(!dnsmsg_type_parse("aaaa") && !dnsmsg_type_parse("AXFR") && !dnsmsg_type_parse(""));
    return 0;
}
