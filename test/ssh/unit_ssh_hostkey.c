/* Verify reference PKCS#8/OpenSSH fixtures, persistence, permissions and invalid keys. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/scratch.h"
#include "base/fmt.h"
#include "proto/json_write.h"
#include "ssh/ssh_hostkey.h"
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char *const types[] = {"rsa", "ecdsa", "ed25519"};
static char root[512], path[600], output[2400];
static void copy_fixture(unsigned i, const char *suffix)
{
    char src[128], buf[8192];
    fmt(src, sizeof src, "test/testdata/ssh/%s.%s", types[i], suffix);
    int fd = open(src, O_RDONLY);
    CHECK(fd >= 0);
    ssize_t n = read(fd, buf, sizeof buf);
    CHECK(n > 0);
    close(fd);
    fmt(path, sizeof path, "%s/ssh/ssh_host_%s_key", root, types[i]);
    fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0600);
    CHECK(fd >= 0 && !write_all(fd, buf, (size_t)n));
    close(fd);
}
static void keys(void)
{
    struct json_w w;
    json_w_init(&w, output, sizeof output - 1);
    json_obj(&w);
    CHECK(!ssh_hostkey_write(&w));
    json_obj_end(&w);
    CHECK(!w.overflow);
    output[w.len] = 0;
}
static void fixtures(const char *suffix)
{
    for (unsigned i = 0; i < 3; i++)
        copy_fixture(i, suffix);
    ssh_hostkey_init(root, "mem:");
    keys();
    for (unsigned i = 0; i < 3; i++) {
        char src[128], pub[768];
        fmt(src, sizeof src, "test/testdata/ssh/%s.pub", types[i]);
        int fd = open(src, O_RDONLY);
        CHECK(fd >= 0);
        ssize_t n = read(fd, pub, sizeof pub - 1);
        CHECK(n > 0);
        close(fd);
        pub[n] = 0;
        CHECK(strstr(output, pub));
    }
}
int main(void)
{
    scratch_dir(root, sizeof root, "ssh-unit");
    ssh_hostkey_init(root, "mem:");
    keys();
    char first[sizeof output];
    strcpy(first, output);
    ssh_hostkey_init(root, "mem:");
    keys();
    CHECK_STR(first, output);
    fmt(path, sizeof path, "%s/ssh", root);
    struct stat st;
    CHECK(!stat(path, &st) && (st.st_mode & 0777) == 0700);
    for (unsigned i = 0; i < 3; i++) {
        fmt(path, sizeof path, "%s/ssh/ssh_host_%s_key", root, types[i]);
        CHECK(!stat(path, &st) && (st.st_mode & 0777) == 0600);
        char header[28];
        int key_fd = open(path, O_RDONLY);
        CHECK(key_fd >= 0 && read(key_fd, header, sizeof header) == sizeof header);
        CHECK(!memcmp(header, "-----BEGIN PRIVATE KEY-----\n", sizeof header));
        close(key_fd);
    }
    fixtures("pem");
    fixtures("openssh");
    ssh_hostkey_init(root, "mem:");
    int fd = open(path, O_WRONLY | O_TRUNC);
    CHECK(fd >= 0 && !write_all(fd, "bad", 3));
    close(fd);
    struct json_w w;
    json_w_init(&w, output, sizeof output);
    CHECK(ssh_hostkey_write(&w) == -1 && !w.len);
    ssh_hostkey_init("", "mem:");
    CHECK(ssh_hostkey_write(&w) == -1);
    for (unsigned i = 0; i < 3; i++) {
        fmt(path, sizeof path, "%s/ssh/ssh_host_%s_key", root, types[i]);
        CHECK(!unlink(path));
    }
    fmt(path, sizeof path, "%s/ssh", root);
    CHECK(!rmdir(path));
    char nested[600];
    fmt(nested, sizeof nested, "%s/missing/deep", root);
    ssh_hostkey_init(nested, "mem:");
    keys();
    for (unsigned i = 0; i < 3; i++) {
        fmt(path, sizeof path, "%s/ssh/ssh_host_%s_key", nested, types[i]);
        CHECK(!unlink(path));
    }
    fmt(path, sizeof path, "%s/ssh", nested);
    CHECK(!rmdir(path));
    CHECK(!rmdir(nested));
    fmt(path, sizeof path, "%s/missing", root);
    CHECK(!rmdir(path));
    /* A file in the key directory's way leaves no keys to advertise. */
    fmt(path, sizeof path, "%s/file", root);
    int file = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    CHECK(file >= 0 && !close(file));
    fmt(nested, sizeof nested, "%s/file/deep", root);
    ssh_hostkey_init(nested, "mem:");
    json_w_init(&w, output, sizeof output);
    CHECK(ssh_hostkey_write(&w) == -1 && !w.len);
    CHECK(!unlink(path) && !rmdir(root));
    return 0;
}
