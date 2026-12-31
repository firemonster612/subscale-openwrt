/* Resolve tailnet SSH destinations and exec the system client with pinned host keys.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "cli/cli_ssh.h"
#include "base/flag.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/lit.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_out.h"
#include "cli/cli_peer_lookup.h"
#include "cli/cli_socket.h"
#include "cli/cli_status.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_value.h"
#include <errno.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

enum {
    SSH_QUOTE_MAX = 4 * SSH_PATH_MAX + 3
};

static int find_ssh(char out[SSH_PATH_MAX])
{
    out[0] = 0;
    const char *path = getenv("PATH");
    int denied = 0;
    if (path && !*path)
        path = NULL;
    while (path) {
        size_t n = strcspn(path, ":");
        if (fmt(out, SSH_PATH_MAX, "%.*s%sssh", (int)n, path, n ? "/" : "") < SSH_PATH_MAX) {
            struct stat st;
            if (!stat(out, &st) && !S_ISDIR(st.st_mode)) {
                if (!access(out, X_OK)) {
                    if (*out != '/')
                        return cli_fail("no system 'ssh' command found: exec: \"ssh\": cannot run "
                                        "executable found relative to current directory");
                    return 0;
                }
                denied |= errno == EACCES;
            }
        }
        path += n;
        path = *path ? path + 1 : NULL;
    }
    return cli_fail("no system 'ssh' command found: exec: \"ssh\": %s",
                    denied ? "permission denied" : "executable file not found in $PATH");
}

static void host_name(struct cli_json_view peers, const char *host, int dns, char out[512])
{
    fmt_copy(out, 512, host);
    struct cli_json_view peer;
    CLI_PEER_MATCHES(peer, peers, host)
    {
        cli_json_text(peer, "DNSName", out, 512);
        if (dns)
            return;
        size_t at = 0;
        struct cli_json_view ips = cli_json_get(peer, "TailscaleIPs"), v;
        int first = 1;
        while ((v = cli_json_item(ips, &at)).json) {
            char text[64];
            if (json_value_string(v.json, v.len, text, sizeof text))
                continue;
            if (first || !strchr(text, ':'))
                fmt_copy(out, 512, text);
            first = 0;
            if (!strchr(text, ':'))
                return;
        }
        return;
    }
}

static int proxy_option(char out[2 * SSH_QUOTE_MAX + 80])
{
    char self[SSH_QUOTE_MAX], socket[SSH_QUOTE_MAX + 16] = "";
    if (flag_quote(self, sizeof self, cli_executable()) >= sizeof self)
        return cli_fail("SSH executable path too long");
    if (strcmp(cli_socket_path(), TS_DEFAULT_SOCKET_PATH) != 0) {
        char quoted[SSH_QUOTE_MAX];
        if (flag_quote(quoted, sizeof quoted, cli_socket_path()) >= sizeof quoted)
            return cli_fail("SSH socket path too long");
        fmt(socket, sizeof socket, "--socket=%s", quoted);
    }
    fmt(out, 2 * SSH_QUOTE_MAX + 80, "ProxyCommand %s %s nc %%h %%p", self, socket);
    return 0;
}

static void debug_quote(const char *text)
{
    write_all(2, LIT("\""));
    while (*text) {
        char piece[513], quoted[4 * sizeof piece];
        size_t n = strlen(text);
        if (n >= sizeof piece) {
            n = sizeof piece - 1;
            while (n && ((unsigned char)text[n] & 0xc0) == 0x80)
                n--;
            if (!n)
                n = sizeof piece - 1;
        }
        memcpy(piece, text, n);
        piece[n] = 0;
        size_t len = flag_quote(quoted, sizeof quoted, piece);
        write_all(2, quoted + 1, len - 2);
        text += n;
    }
    write_all(2, LIT("\""));
}

static void debug_argv(char *const *args)
{
    cli_log_time();
    write_all(2, LIT("Running: "));
    debug_quote(args[0]);
    write_all(2, LIT(", ["));
    for (unsigned i = 0; args[i]; i++) {
        if (i)
            write_all(2, LIT(" "));
        debug_quote(args[i]);
    }
    write_all(2, LIT("] ...\n"));
}

int cli_ssh(int argc, char **argv)
{
    if (argc < 1)
        return cli_fail("usage: tailscale ssh [user@]<host>");
    if (argc > SSH_ARGS_MAX)
        return cli_fail("too many SSH arguments");
    struct lc_response status, prefs;
    if (lc_get(cli_status_path(CLI_STATUS_WITH_PEERS), &status))
        return 1;
    char prefs_json[IPN_PREFS_INDENTED + 1];
    if (lc_get_into("/localapi/v0/prefs", prefs_json, sizeof prefs_json, &prefs))
        return 1;
    int dns = cli_json_true(cli_json_get(lc_json(&prefs), "CorpDNS"));
    char ssh[SSH_PATH_MAX], file[SSH_PATH_MAX];
    if (find_ssh(ssh))
        return 1;
    struct cli_json_view peers = cli_json_get(lc_json(&status), "Peer");
    if (cli_ssh_known_hosts(peers, file))
        return 1;
    char host[512], destination[1024], quoted[SSH_QUOTE_MAX], known[SSH_QUOTE_MAX + 40];
    const char *at = strchr(argv[0], '@');
    host_name(peers, at ? at + 1 : argv[0], dns, host);
    if (fmt(destination, sizeof destination, "%.*s%s%s", at ? (int)(at - argv[0]) : 0, argv[0],
            at && at != argv[0] ? "@" : "", host) >= sizeof destination)
        return cli_fail("SSH destination too long");
    if (flag_quote(quoted, sizeof quoted, file) >= sizeof quoted)
        return cli_fail("SSH known hosts path too long");
    fmt(known, sizeof known, "UserKnownHostsFile %s", quoted);
    char proxy[2 * SSH_QUOTE_MAX + 80];
    if (proxy_option(proxy))
        return 1;
    /* Linux limits execve argument storage to at most 6 MiB, below SSH_ARGS_MAX pointers. */
    char *args[(size_t)argc + 16];
    unsigned used = 0;
    args[used++] = ssh;
    int debug = 0;
    const char *debug_env = getenv("TS_DEBUG_SSH_EXEC");
    if (debug_env)
        flag_parse_bool(debug_env, &debug);
    if (debug)
        args[used++] = "-vvv";
    args[used++] = "-o";
    args[used++] = known;
    args[used++] = "-o";
    args[used++] = "UpdateHostKeys no";
    args[used++] = "-o";
    args[used++] = "StrictHostKeyChecking yes";
    args[used++] = "-o";
    args[used++] = "CanonicalizeHostname no";
    args[used++] = "-o";
    args[used++] = proxy;
    args[used++] = destination;
    for (int i = 1; i < argc; i++)
        args[used++] = argv[i];
    args[used] = NULL;
    if (debug)
        debug_argv(args);
    execv(ssh, args);
    return cli_fail("%s", go_errno_text(errno));
}
