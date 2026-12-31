/* DNS label, hostname and service name checks fail with util/dnsname's and tailcfg's errors,
 * quoting names and bytes as Go's %q does. */
#include "../support/check.h"
#include "base/fmt.h"
#include "cli/cli.h"
#include "cli/cli_dns_name.h"
#include <string.h>

static void hostname(const char *name, const char *error)
{
    cli_clear_error();
    CHECK(cli_dns_hostname_valid(name) == (*error != 0));
    CHECK_STR(cli_error_text(), error);
}
static void service(const char *name, const char *error)
{
    cli_clear_error();
    CHECK(cli_service_name_valid(name) == (*error != 0));
    CHECK_STR(cli_error_text(), error);
}

int main(void)
{
    char long_label[70];
    memset(long_label, 'x', 64);
    long_label[64] = 0;
    hostname("host", "");
    hostname(".host.example.", "");
    hostname("", "empty DNS label");
    hostname("foo..", "empty DNS label");
    hostname("a..b", "\"\" is not a valid DNS label");
    hostname(long_label,
             "\"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\" is too "
             "long, max length is 63 bytes");
    hostname("-a", "\"-a\" is not a valid DNS label: must start with a letter or number");
    hostname("a\x01"
             "b",
             "\"a\\x01b\" contains invalid character '\\x01'");
    hostname("a b", "\"a b\" contains invalid character ' '");
    hostname("a\xc3\xa9"
             "b",
             "\"a\xc3\xa9"
             "b\" is not a valid DNS label: contains invalid character '\xc3\x83'");
    service("svc:web", "");
    service("web", "\"web\" is not a valid service name: must start with 'svc:'");
    service("svc:",
            "\"svc:\" is not a valid service name: must not be empty after the 'svc:' "
            "prefix");
    service("svc:a.b", "\"a.b\" is not a valid DNS label: contains invalid character '.'");
    service("svc:a'b", "\"a'b\" is not a valid DNS label: contains invalid character '\\''");
    service("svc:a\"b", "\"a\\\"b\" is not a valid DNS label: contains invalid character '\"'");
    CHECK(cli_service_label("svc:web") && !strcmp(cli_service_label("svc:web"), "web"));
    CHECK(!cli_service_label("web"));
    return 0;
}
