/* The SSH known_hosts file goes in $XDG_CONFIG_HOME/tailscale, made 0700 with its parents; a
 * failure names the directory that could not be made. A 16384-bit RSA key is written, and a
 * key too long to hold is skipped without losing the other peers' keys. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/scratch.h"
#include "base/fmt.h"
#include "cli/cli.h"
#include "cli/cli_ssh.h"
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Peer aa advertises an ssh-rsa key of `len` base64 bytes, peer bb a short one. */
static void long_key(const char *file, size_t len, int written)
{
    static char key[5000], peers[6000], want[6000], got[6000];
    memset(key, 'A', len);
    key[len] = 0;
    fmt(peers, sizeof peers,
        "{\"nodekey:aa\":{\"DNSName\":\"big.ts.net.\",\"TailscaleIPs\":[\"100.64.0.9\"],"
        "\"sshHostKeys\":[\"ssh-rsa %s\"]},"
        "\"nodekey:bb\":{\"DNSName\":\"good.ts.net.\",\"TailscaleIPs\":[\"100.64.0.2\"],"
        "\"sshHostKeys\":[\"ssh-ed25519 AAAAC3Nz\"]}}",
        key);
    char path[SSH_PATH_MAX];
    CHECK(!cli_ssh_known_hosts((struct cli_json_view){peers, strlen(peers)}, path));
    CHECK_STR(path, file);
    size_t n = 0;
    if (written)
        n = fmt(want, sizeof want, "big.ts.net. ssh-rsa %s\n100.64.0.9 ssh-rsa %s\n", key, key);
    fmt(want + n, sizeof want - n,
        "good.ts.net. ssh-ed25519 AAAAC3Nz\n100.64.0.2 ssh-ed25519 AAAAC3Nz\n");
    read_file(file, got, sizeof got);
    CHECK_STR(got, want);
    CHECK(!unlink(file));
}

int main(void)
{
    char dir[128], config[160], want[SSH_PATH_MAX], file[SSH_PATH_MAX];
    scratch_dir(dir, sizeof dir, "cli-ssh-hosts");

    fmt(config, sizeof config, "%s/config", dir);
    CHECK(!setenv("XDG_CONFIG_HOME", config, 1));
    CHECK(!cli_ssh_known_hosts((struct cli_json_view){"{}", 2}, file));
    fmt(want, sizeof want, "%s/tailscale/ssh_known_hosts", config);
    CHECK_STR(file, want);
    struct stat st;
    CHECK(!stat(file, &st) && S_ISREG(st.st_mode) && !st.st_size && !unlink(file));
    fmt(want, sizeof want, "%s/tailscale", config);
    CHECK(!stat(want, &st) && (st.st_mode & 0777) == 0700 && !rmdir(want));
    CHECK(!stat(config, &st) && (st.st_mode & 0777) == 0700 && !rmdir(config));

    fmt(want, sizeof want, "%s/tailscale/ssh_known_hosts", config);
    long_key(want, 2800, 1);
    long_key(want, 4500, 0);
    fmt(want, sizeof want, "%s/tailscale", config);
    CHECK(!rmdir(want) && !rmdir(config));

    int fd = open(config, O_WRONLY | O_CREAT | O_EXCL, 0600);
    CHECK(fd >= 0 && !close(fd));
    CHECK(cli_ssh_known_hosts((struct cli_json_view){"{}", 2}, file) == 1);
    fmt(want, sizeof want, "mkdir %s/tailscale: not a directory", config);
    CHECK_STR(cli_error_text(), want);
    CHECK(!unlink(config) && !rmdir(dir));
    return 0;
}
