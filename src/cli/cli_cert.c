#define _GNU_SOURCE
/* Fetch cert/key pairs and atomically write only changed files, as tailscale cert. */
/* Ported from Tailscale v1.104.7; Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "cli/cli_cert.h"
#include "acme/acme_crypto.h"
#include "base/atomic_file.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/lit.h"
#include "base/url.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_status.h"
#include "ipn/ipn_state.h"
#include "proto/json_value.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>
enum cert_part {
    CERT_PUBLIC,
    CERT_PRIVATE
};

static int write_changed(const char *path, const char *data, size_t len, mode_t mode)
{
    if (!strcmp(path, "-"))
        return write_all(1, data, len) ? -1 : 0;
    char chunk[2048];
    int fd = open(path, O_RDONLY | O_CLOEXEC), same = fd >= 0;
    size_t off = 0;
    while (same) {
        ssize_t n = read(fd, chunk, sizeof chunk);
        if (n < 0 && errno == EINTR)
            continue;
        if (!n) {
            same = off == len;
            break;
        }
        if (n < 0 || (size_t)n > len - off || memcmp(chunk, data + off, (size_t)n) != 0) {
            same = 0;
            break;
        }
        off += (size_t)n;
    }
    if (fd >= 0)
        close(fd);
    if (same)
        return 0;
    return atomic_file_write(path, data, len, mode) ? -1 : 1;
}
static int output(const char *path, const char *data, size_t len, enum cert_part part, int logfd)
{
    if (!*path)
        return 0;
    int changed = write_changed(path, data, len, part == CERT_PRIVATE ? 0600 : 0644);
    if (changed < 0)
        return cli_fail("writing %s: %s", path, go_errno_text(errno));
    if (strcmp(path, "-") != 0) {
        if (changed)
            fd_printf(logfd, "Wrote %s to %s\n",
                      part == CERT_PRIVATE ? "private key" : "public cert", path);
        else
            fd_printf(logfd, "%s unchanged at %s\n",
                      part == CERT_PRIVATE ? "Private key" : "Public cert", path);
    }
    return 0;
}
/* Appends Go's %q of one CertDomains entry to hint at *used, after a space unless first. */
static void append_domain(char *hint, size_t cap, size_t *used, struct cli_json_view v, int first)
{
    char domain[256];
    if (json_value_string(v.json, v.len, domain, sizeof domain))
        domain[0] = 0;
    if (!first && *used < cap)
        *used += fmt(hint + *used, cap - *used, " ");
    if (*used < cap)
        *used += flag_quote(hint + *used, cap - *used, domain);
}
/* The CertDomains hint: the one domain, or every option as Go prints a []string with %q. */
static void domains_hint(char *hint, size_t cap, struct cli_json_view domains, size_t count)
{
    size_t used = fmt(hint, cap, count == 1 ? "\nFor domain, use " : "\nValid domain options: [");
    size_t at = 0;
    struct cli_json_view v;
    for (int first = 1; (v = cli_json_item(domains, &at)).json; first = 0)
        append_domain(hint, cap, &used, v, first);
    if (used < cap)
        fmt(hint + used, cap - used, count == 1 ? ".\n" : "].\n");
}
static int usage_hint(void)
{
    struct lc_response r;
    char hint[768] = "", state[32];
    if (!lc_get(cli_status_path(CLI_STATUS_WITHOUT_PEERS), &r)) {
        struct cli_json_view domains = cli_json_get(lc_json(&r), "CertDomains");
        cli_json_text(lc_json(&r), "BackendState", state, sizeof state);
        size_t at = 0, count = 0;
        while (cli_json_item(domains, &at).json)
            count++;
        if (cli_state_parse(state) != IPN_RUNNING)
            fmt(hint, sizeof hint, "\nTailscale is not running.\n");
        else if (!count)
            fmt(hint, sizeof hint,
                "\nHTTPS cert support is not enabled/configured for your tailnet.\n");
        else
            domains_hint(hint, sizeof hint, domains, count);
    }
    return cli_fail("Usage: tailscale cert [flags] <domain>%s", hint);
}
const char *cli_cert_fetch(const char *name, int64_t min_validity, struct lc_response *r)
{
    char domain[ACME_DOMAIN_MAX * 3], duration[FMT_DURATION_MAX], encoded[FMT_DURATION_MAX * 3],
        path[1024];
    if (url_escape(domain, sizeof domain, name)) {
        cli_fail("invalid domain");
        return NULL;
    }
    fmt_duration(duration, sizeof duration, min_validity);
    url_escape(encoded, sizeof encoded, duration);
    fmt(path, sizeof path, "/localapi/v0/cert/%s?type=pair&min_validity=%s", domain, encoded);
    if (lc_get(path, r))
        return NULL;
    const char *cert = strstr(r->body, "-----BEGIN CERTIFICATE-----");
    if (!cert)
        cli_fail("invalid cert/key response");
    return cert;
}

int cli_cert(int argc, char **argv)
{
    if (cli_flag_bool("serve-demo", 0))
        return cli_cert_demo(argc, argv);
    if (argc != 1)
        return usage_hint();
    const char *certfile = cli_flag_str("cert-file", ""), *keyfile = cli_flag_str("key-file", "");
    char default_cert[ACME_DOMAIN_MAX + 16], default_key[ACME_DOMAIN_MAX + 16];
    if (!*certfile && !*keyfile) {
        const char *domain = argv[0];
        int wildcard = !strncmp(domain, LIT("*."));
        fmt(default_cert, sizeof default_cert, "%s%s.crt", wildcard ? "wildcard_." : "",
            domain + (wildcard ? 2 : 0));
        fmt(default_key, sizeof default_key, "%s%s.key", wildcard ? "wildcard_." : "",
            domain + (wildcard ? 2 : 0));
        certfile = default_cert;
        keyfile = default_key;
    }
    struct lc_response r;
    const char *cert = cli_cert_fetch(argv[0], cli_flag_int("min-validity", 0), &r);
    if (!cert)
        return 1;
    int logfd = !strcmp(certfile, "-") || !strcmp(keyfile, "-") ? 2 : 1;
    return output(certfile, cert, r.len - (size_t)(cert - r.body), CERT_PUBLIC, logfd) ||
        output(keyfile, r.body, (size_t)(cert - r.body), CERT_PRIVATE, logfd);
}
