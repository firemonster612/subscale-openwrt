/* Render ipnstate.Status.WriteHTML into a caller-owned buffer. */
/* Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/ascii.h"
#include "base/fmt.h"
#include "base/gotime.h"
#include "base/key.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "cli/cli_status.h"
#include "cli/cli_status_web.h"
#include "cli/cli_target.h"
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>
#include <time.h>

struct status_html {
    char *out;
    size_t len, cap;
};

static void html_write(struct status_html *h, const char *f, ...)
    __attribute__((format(printf, 2, 3)));
static void html_write(struct status_html *h, const char *f, ...)
{
    if (h->len >= h->cap)
        return;
    va_list ap;
    va_start(ap, f);
    h->len += vfmt(h->out + h->len, h->cap - h->len, f, ap);
    va_end(ap);
}

static void html_escape(struct status_html *h, const char *s, size_t len)
{
    for (size_t i = 0; i < len && h->len < h->cap; i++) {
        switch (s[i]) {
        case '&':
            html_write(h, "&amp;");
            break;
        case '<':
            html_write(h, "&lt;");
            break;
        case '>':
            html_write(h, "&gt;");
            break;
        case 39:
            html_write(h, "&#39;");
            break;
        case '"':
            html_write(h, "&#34;");
            break;
        default:
            h->out[h->len++] = s[i];
            break;
        }
    }
}

static const char *os_emoji(const char *os)
{
    static const char *const icons[][2] = {{"linux", "🐧"},   {"macOS", "🍎"},   {"windows", "🖥️"},
                                           {"iOS", "📱"},     {"tvOS", "🍎📺"},  {"android", "🤖"},
                                           {"freebsd", "👿"}, {"openbsd", "🐡"}, {"illumos", "☀️"},
                                           {"solaris", "🌤️"}};
    for (size_t i = 0; i < sizeof icons / sizeof icons[0]; i++)
        if (!strcmp(os, icons[i][0]))
            return icons[i][1];
    return "👽";
}

static void sanitize_hostname(char out[64], const char *host)
{
    static const char *const suffixes[] = {".local", ".localdomain", ".lan"};
    size_t n = strlen(host), first = 0, used = 0;
    for (size_t i = 0; i < sizeof suffixes / sizeof suffixes[0]; i++) {
        size_t len = strlen(suffixes[i]);
        if (n >= len && !memcmp(host + n - len, suffixes[i], len))
            n -= len;
    }
    if (n > 63)
        n = 63;
    while (first < n && !ascii_is_alnum(host[first]))
        first++;
    while (first < n && !ascii_is_alnum(host[n - 1]))
        n--;
    for (size_t i = first; i < n; i++) {
        if (ascii_is_alnum(host[i]))
            out[used++] = ascii_to_lower(host[i]);
        else if (host[i] && strchr("-_ .@", host[i]))
            out[used++] = '-';
    }
    out[used] = 0;
}

static void node_name(struct status_html *h, const struct cli_status *st, const struct cli_peer *p)
{
    size_t n = cli_dns_base_len(p->dns_name, st->magic_dns_suffix);
    html_escape(h, p->dns_name, n);
    html_write(h, "</b>");
    if (p->user_id == st->self.user_id) {
        char host[64];
        sanitize_hostname(host, p->host_name);
        if (*host && (strlen(host) != n || strncasecmp(host, p->dns_name, n) != 0))
            html_write(h, "<br>%s", host);
    }
}

static void activity(struct status_html *h, const char *when, struct timespec now)
{
    struct gotime t;
    if (gotime_parse(&t, when, strlen(when)) || (!t.sec && !t.nsec))
        return;
    int64_t sec = now.tv_sec + GO_UNIX_OFFSET - t.sec;
    int64_t sub = now.tv_nsec - (int64_t)t.nsec;
    int64_t ns;
    if (sec < INT64_MIN / 1000000000 + 1)
        ns = INT64_MIN;
    else if (sec > INT64_MAX / 1000000000 - 1)
        ns = INT64_MAX;
    else
        ns = sec * 1000000000 + sub;
    int recent = ns < INT64_C(300000000000);
    int64_t round = ns / 1000000000;
    int64_t fraction = ns % 1000000000;
    if (fraction >= 500000000 && round < INT64_MAX / 1000000000)
        round++;
    if (fraction <= -500000000 && round > INT64_MIN / 1000000000)
        round--;
    char duration[FMT_DURATION_MAX];
    fmt_duration(duration, sizeof duration, round * 1000000000);
    html_write(h, "%s%s ago%s", recent ? "<b>" : "", duration, recent ? "</b>" : "");
}

static void peer_row(struct status_html *h, const struct cli_status *st, const struct cli_peer *p,
                     struct timespec now)
{
    static const struct node_public zero;
    struct node_public node;
    char key[KEY_NODE_SHORT_MAX + 1] = "", ip[NETADDR_TEXT_MAX] = "";
    if (!key_node_parse(&node, p->key) && !key_node_equal(&zero, &node)) {
        key[0] = '[';
        key_node_short(key + 1, &node);
        key[6] = ']';
        key[7] = 0;
    }
    if (p->nips)
        netaddr_format(&p->ips[0], ip, sizeof ip);
    html_write(h, "<tr><td>%s</td><td class=acenter>%s</td><td><b>", key, os_emoji(p->os));
    node_name(h, st, p);
    html_write(h, "<div class=\"tailaddr\">%s</div></td><td class=\"acenter owner\">", ip);
    for (size_t i = 0; i < st->nusers; i++)
        if (st->users[i].id == p->user_id) {
            html_escape(h, st->users[i].login, strcspn(st->users[i].login, "@"));
            break;
        }
    html_write(
        h, "</td><td class=\"aright\">%lld</td><td class=\"aright\">%lld</td><td class=\"aright\">",
        (long long)p->rx_bytes, (long long)p->tx_bytes);
    activity(h, p->last_write, now);
    html_write(h, "</td><td>");
    if (p->active && (*p->cur_addr || *p->relay)) {
        html_write(h, *p->cur_addr ? "direct <b>" : "relay <b>");
        const char *address = *p->cur_addr ? p->cur_addr : p->relay;
        html_escape(h, address, strlen(address));
        html_write(h, "</b>");
    }
    html_write(h, "</td></tr>\n");
}

size_t cli_status_html(char *out, size_t cap, const struct cli_status *st)
{
    struct status_html h = {.out = out, .cap = cap};
    html_write(&h,
               "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n"
               "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n"
               "<title>Tailscale State</title>\n<style>\nbody { font-family: monospace; }\n"
               ".owner { text-decoration: underline; }\n.tailaddr { font-style: italic; }\n"
               ".acenter { text-align: center; }\n.aright { text-align: right; }\n"
               "table, th, td { border: 1px solid black; border-spacing : 0; border-collapse : "
               "collapse; }\n"
               "thead { background-color: #FFA500; }\nth, td { padding: 5px; }\ntd { "
               "vertical-align: top; }\n"
               "table tbody tr:nth-child(even) td { background-color: #f5f5f5; }\n"
               "</style>\n</head>\n<body>\n<h1>Tailscale State</h1>\n<p>Tailscale IP: ");
    for (size_t i = 0; i < st->nips; i++) {
        char ip[NETADDR_TEXT_MAX];
        netaddr_format(&st->ips[i], ip, sizeof ip);
        html_write(&h, "%s%s", i ? ", " : "", ip);
    }
    html_write(
        &h,
        "<table>\n<thead>\n<tr><th>Peer</th><th>OS</th><th>Node</th><th>Owner</th>"
        "<th>Rx</th><th>Tx</th><th>Activity</th><th>Connection</th></tr>\n</thead>\n<tbody>\n");
    uint16_t order[CLI_MAX_PEERS];
    size_t count = cli_status_sorted_peers(st, order);
    struct timespec now = loop_wall_clock();
    for (size_t i = 0; i < count; i++)
        peer_row(&h, st, &st->peers[order[i]], now);
    html_write(&h, "</tbody>\n</table>\n</body>\n</html>\n");
    return h.len;
}
