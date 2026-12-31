/* Write advertised SSH host keys in the reference order, retaining unchanged files.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/ascii.h"
#include "base/fmt.h"
#include "base/fs.h"
#include "base/go_errno.h"
#include "base/path.h"
#include "cli/cli.h"
#include "cli/cli_json.h"
#include "cli/cli_ssh.h"
#include "proto/json_value.h"
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

/* Room for a 16384-bit RSA key (about 2.8 KB); a longer key is skipped. */
enum {
    SSH_HOST_KEY_MAX = 4096
};
enum known_mode {
    KNOWN_COMPARE,
    KNOWN_WRITE
};
struct known_output {
    int fd, different;
    enum known_mode mode;
};

static int config_path(char out[SSH_PATH_MAX])
{
    const char *base = getenv("XDG_CONFIG_HOME"), *home = getenv("HOME");
    size_t n;
    if (base && *base)
        n = fmt(out, SSH_PATH_MAX, "%s/tailscale", base);
    else if (home && *home)
        n = fmt(out, SSH_PATH_MAX, "%s/.config/tailscale", home);
    else
        return cli_fail("neither $XDG_CONFIG_HOME nor $HOME are defined");
    if (n >= SSH_PATH_MAX)
        return cli_fail("configuration path too long");
    path_clean(out);
    n = strlen(out);
    size_t failed;
    if (fs_mkdir_all(out, 0700, &failed))
        return cli_fail("mkdir %.*s: %s", (int)failed, out, go_errno_text(errno));
    return fmt(out + n, SSH_PATH_MAX - n, "/ssh_known_hosts") >= SSH_PATH_MAX - n
        ? cli_fail("configuration path too long")
        : 0;
}

static int known_line(struct known_output *out, const char *host, const char *key)
{
    char line[256 + SSH_HOST_KEY_MAX + 3];
    size_t n = fmt(line, sizeof line, "%s %s\n", host, key);
    if (n >= sizeof line)
        return cli_fail("SSH host key too long");
    if (out->mode == KNOWN_WRITE)
        return write_all(out->fd, line, n) ? cli_fail("write known hosts: %s", go_errno_text(errno))
                                           : 0;
    size_t off = 0;
    while (!out->different && off < n) {
        char current[256];
        size_t cap = n - off < sizeof current ? n - off : sizeof current;
        ssize_t got = read(out->fd, current, cap);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0 || memcmp(current, line + off, (size_t)got) != 0)
            out->different = 1;
        else
            off += (size_t)got;
    }
    return 0;
}

static int peer_keys(struct known_output *out, struct cli_json_view peer)
{
    char dns[256], ip[64], key[SSH_HOST_KEY_MAX];
    cli_json_text(peer, "DNSName", dns, sizeof dns);
    size_t cursor = 0;
    struct cli_json_view keys = cli_json_get(peer, "sshHostKeys");
    struct cli_json_view ips = cli_json_get(peer, "TailscaleIPs"), v, item;
    while ((v = cli_json_item(keys, &cursor)).json) {
        if (json_value_string(v.json, v.len, key, sizeof key))
            continue;
        const char *start = key;
        key[(start - key) + ascii_trim_space(&start, strlen(key))] = 0;
        if (start[strcspn(start, "\r\n")])
            continue;
        if (known_line(out, dns, start))
            return 1;
        size_t at = 0;
        while ((item = cli_json_item(ips, &at)).json) {
            if (json_value_string(item.json, item.len, ip, sizeof ip))
                return cli_fail("invalid peer IP");
            if (known_line(out, ip, start))
                return 1;
        }
    }
    return 0;
}

static int known_keys(struct known_output *out, struct cli_json_view peers)
{
    char previous[80] = "", key[80], best[80];
    for (;;) {
        struct cli_json_view peer, chosen = {0};
        size_t cursor = 0;
        best[0] = 0;
        while ((peer = cli_json_next(peers, &cursor, key, sizeof key)).json) {
            if (strcmp(key, previous) <= 0 || (*best && strcmp(key, best) >= 0))
                continue;
            fmt_copy(best, sizeof best, key);
            chosen = peer;
        }
        if (!chosen.json)
            return 0;
        if (peer_keys(out, chosen))
            return 1;
        memcpy(previous, best, strlen(best) + 1);
    }
}

int cli_ssh_known_hosts(struct cli_json_view peers, char file[SSH_PATH_MAX])
{
    if (config_path(file))
        return 1;
    struct known_output out = {open(file, O_RDONLY | O_CLOEXEC), 0, KNOWN_COMPARE};
    out.different = out.fd < 0;
    int code = known_keys(&out, peers);
    char extra;
    ssize_t got;
    do {
        got = out.fd < 0 ? -1 : read(out.fd, &extra, 1);
    } while (got < 0 && errno == EINTR);
    out.different |= got != 0;
    if (out.fd >= 0)
        close(out.fd);
    if (code || !out.different)
        return code;
    out.fd = open(file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (out.fd < 0)
        return cli_fail("open %s: %s", file, go_errno_text(errno));
    out.mode = KNOWN_WRITE;
    code = known_keys(&out, peers);
    if (close(out.fd) && !code)
        return cli_fail("close %s: %s", file, go_errno_text(errno));
    return code;
}
