/* Read bounded JSON or HuJSON configuration without retaining file buffers. */
#define _GNU_SOURCE
#include "base/hujson.h"
#include "base/log.h"
#include "ipn/ipn_config_imds.h"
#include "ipn/ipn_config_internal.h"
#include "proto/json.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

static char ipn_config_text[16384];

static int accept_token(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    (void)ctx;
    return t == JSON_KEY && (truncated || memchr(s, 0, n));
}

static const char *decode(const char *path, size_t used, size_t *len)
{
    if (hujson_standardize(ipn_config_text, used)) {
        errno = EINVAL;
        return NULL;
    }
    struct json_parser parser;
    char scratch[256];
    json_init(&parser, scratch, sizeof scratch, accept_token, NULL);
    if (json_feed(&parser, (const uint8_t *)ipn_config_text, used) < 0 ||
        json_feed(&parser, NULL, 0) != JSON_DONE) {
        log_printf("invalid configuration JSON in %s", path);
        errno = EINVAL;
        return NULL;
    }
    *len = used;
    return ipn_config_text;
}

const char *ipn_config_read(const char *path, size_t *len)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        errno = ENOENT;
        return NULL;
    }
    size_t used = 0;
    for (;;) {
        ssize_t n = read(fd, ipn_config_text + used, sizeof ipn_config_text - used);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 || (n > 0 && (size_t)n == sizeof ipn_config_text - used)) {
            close(fd);
            errno = n < 0 ? ENOENT : EINVAL;
            return NULL;
        }
        if (!n)
            break;
        used += (size_t)n;
    }
    close(fd);
    return decode(path, used, len);
}

const char *ipn_config_read_vm(size_t *len)
{
    ssize_t used = ipn_config_imds_read(ipn_config_text, sizeof ipn_config_text);
    return used < 0 ? NULL : decode(IPN_CONFIG_VM_USER_DATA, (size_t)used, len);
}
