/* DNS label, hostname and service name rules, after Tailscale util/dnsname and
 * tailcfg.ServiceName. BSD-3-Clause, Copyright Tailscale Inc & contributors. */
#include "cli/cli_dns_name.h"
#include "base/ascii.h"
#include "base/dnsmsg.h"
#include "base/flag_quote.h"
#include "cli/cli.h"
#include <stddef.h>
#include <string.h>

enum {
    DNS_LABEL_MAX = 63,
    DNS_NAME_MAX = 254, /* with its trailing dot */
    QUOTED_MAX = CLI_ERROR_MAX
};

/* Go's %q of a byte, which quotes it as the rune of the same value: strconv.QuoteRune. */
static void quote_byte(char out[16], unsigned char c)
{
    if (c == '\'' || !c) {
        memcpy(out, c ? "'\\''" : "'\\x00'", c ? 5 : 7);
        return;
    }
    char rune[3] = {(char)c, 0, 0};
    if (c >= 0x80) { /* U+0080 to U+00FF in UTF-8 */
        rune[0] = (char)(0xc0 | c >> 6);
        rune[1] = (char)(0x80 | (c & 0x3f));
    }
    size_t n = c == '"' ? 3 : flag_quote(out, 16, rune);
    if (c == '"')
        memcpy(out, "'\"'", 4);
    out[0] = out[n - 1] = '\'';
}

/* dnsname.ValidLabel of label[0..n). */
static int dns_label_valid(const char *label, size_t n)
{
    char copy[DNS_NAME_MAX + 1], quoted[QUOTED_MAX], c[16];
    if (!n)
        return cli_fail("empty DNS label");
    const char *text = label;
    if (label[n]) { /* a hostname's label, at most a whole name long */
        size_t keep = n < sizeof copy - 1 ? n : sizeof copy - 1;
        memcpy(copy, label, keep);
        copy[keep] = 0;
        text = copy;
    }
    flag_quote(quoted, sizeof quoted, text);
    if (n > DNS_LABEL_MAX)
        return cli_fail("%s is too long, max length is %d bytes", quoted, DNS_LABEL_MAX);
    if (!ascii_is_alnum(label[0]))
        return cli_fail("%s is not a valid DNS label: must start with a letter or number", quoted);
    if (!ascii_is_alnum(label[n - 1]))
        return cli_fail("%s is not a valid DNS label: must end with a letter or number", quoted);
    for (size_t i = 1; i + 1 < n; i++)
        if (!ascii_is_alnum(label[i]) && label[i] != '-') {
            quote_byte(c, (unsigned char)label[i]);
            return cli_fail("%s is not a valid DNS label: contains invalid character %s", quoted,
                            c);
        }
    return 0;
}

int cli_dns_hostname_valid(const char *name)
{
    if (!*name || !strcmp(name, "."))
        return dns_label_valid("", 0); /* ToFQDN gives ".", whose one label is empty */
    char error[QUOTED_MAX];
    if (dnsmsg_fqdn_error(error, sizeof error, name))
        return cli_fail("%s", error);
    if (*name == '.')
        name++;
    size_t len = strlen(name);
    if (len && name[len - 1] == '.')
        len--;
    for (size_t start = 0;;) {
        size_t n = strcspn(name + start, ".");
        if (n > len - start)
            n = len - start;
        if (dns_label_valid(name + start, n))
            return 1;
        start += n + 1;
        if (start > len)
            return 0;
    }
}

const char *cli_service_label(const char *name)
{
    size_t n = strlen(CLI_SERVICE_PREFIX);
    return strncmp(name, CLI_SERVICE_PREFIX, n) ? NULL : name + n;
}

int cli_service_name_valid(const char *name)
{
    const char *label = cli_service_label(name);
    char quoted[QUOTED_MAX];
    if (!label || !*label) {
        flag_quote(quoted, sizeof quoted, name);
        return cli_fail(label ? "%s is not a valid service name: must not be empty after the "
                                "'svc:' prefix"
                              : "%s is not a valid service name: must start with 'svc:'",
                        quoted);
    }
    return dns_label_valid(label, strlen(label));
}
