/* set-dns as the reference words it: acme_set_dns checks its fields before asking control,
 * acme_set_dns_error words a refused set-dns as controlclient does, and acme_set_dns_failed
 * names the record and value before it as the DNS-01 caller does. */
#include "../netmap/netmap_fixture.h"
#include "../support/check.h"
#include "acme/acme.h"
#include <string.h>

/* LocalBackend.SetDNS: a node to speak for, then a name, then a value. */
static void set_dns_checks(void)
{
    static const char json[] = "{\"Node\":{\"ID\":1,\"User\":1,\"Key\":\"nodekey:"
                               "0000000000000000000000000000000000000000000000000000000000000001"
                               "\",\"Addresses\":[\"100.64.0.1/32\"]}}";
    static uint8_t arena[4096];
    struct netmap map;
    netmap_fixture(&map, arena, sizeof arena, json, sizeof json - 1);
    CHECK_STR(acme_set_dns(NULL, "n", "v", NULL, NULL), "no netmap available");
    CHECK_STR(acme_set_dns(&map, "", "", NULL, NULL), "missing 'name'");
    CHECK_STR(acme_set_dns(&map, "n", "", NULL, NULL), "missing 'value'");
}

int main(void)
{
    set_dns_checks();
    char out[ACME_SET_DNS_ERROR_MAX];
    const char refused[] = "  name is not an ACME challenge for a cert domain\n";
    acme_set_dns_error(out, 403, refused, strlen(refused));
    CHECK_STR(out,
              "set-dns response: 403 Forbidden, name is not an ACME challenge for a cert domain");
    char failed[ACME_SET_DNS_FAILED_MAX];
    acme_set_dns_failed(failed, "_acme-challenge.node1.tail.test", "abc", out);
    CHECK_STR(failed,
              "SetDNS \"_acme-challenge.node1.tail.test\" => \"abc\": set-dns response: "
              "403 Forbidden, name is not an ACME challenge for a cert domain");
    acme_set_dns_error(out, 500, NULL, 0);
    CHECK_STR(out, "set-dns response: 500 Internal Server Error, ");
    /* 201 two-byte runes: the cut keeps 200 of them, 400 bytes. */
    char body[402];
    for (unsigned i = 0; i < 201; i++)
        memcpy(body + 2 * i, "\xc3\xa9", 2);
    acme_set_dns_error(out, 403, body, sizeof body);
    CHECK(strlen(out) == strlen("set-dns response: 403 Forbidden, ") + 400);
    return 0;
}
