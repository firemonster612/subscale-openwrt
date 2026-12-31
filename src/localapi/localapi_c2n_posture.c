/* Collect Linux machine identity at the control plane's request.
 * Ported from Tailscale feature/posture and posture.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64
#include "base/ascii.h"
#include "base/bytes.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/hex.h"
#include "base/lit.h"
#include "base/netlink.h"
#include "health/health.h"
#include "health/health_ids.h"
#include "ipn/ipn.h"
#include "ipn/ipn_policy.h"
#include "localapi/localapi.h"
#include "localapi/localapi_c2n.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_write.h"
#include <errno.h>
#include <fcntl.h>
#include <net/if.h> /* IWYU pragma: keep */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

enum {
    DMI_CHUNK = 1024,
    ENTRY_MAX = 64,
    BIOS_START = 0xf0000,
    BIOS_END = 0x100000,
    BIOS_PARAGRAPH = 16,
    DMI_SERIAL_OFFSET = 7,
    DMI_FORMAT_MIN = 4,
    DMI_END = 127,
    HWADDR_MAX = 32,
    HWADDRS_MAX = 64,
    ARP_TUNNEL = 768,
    ARP_TUNNEL6 = 769,
    ARP_SIT = 776,
    ARP_IPGRE = 778,
    ARP_IP6GRE = 823
};
#define DMI_TABLES "/sys/firmware/dmi/tables/"
struct dmi_reader {
    int fd;
    off_t offset;
    size_t left, pos, end;
    uint8_t buf[DMI_CHUNK];
};
static char localapi_posture_serial[LOCALAPI_C2N_BODY_MAX];

static ssize_t read_at(int fd, void *buf, size_t cap, off_t at)
{
    size_t used = 0;
    while (used < cap) {
        ssize_t n = pread(fd, (uint8_t *)buf + used, cap - used, at + (off_t)used);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return n < 0 ? -1 : (ssize_t)used;
        used += (size_t)n;
    }
    return (ssize_t)used;
}

static int read_file(const char *path, void *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    ssize_t n = fd < 0 ? -1 : read_at(fd, buf, cap, 0);
    int error = n < 0 ? errno : 0;
    if (fd >= 0)
        close(fd);
    if (n < 0)
        return error > 0 ? -error : -EIO;
    return (int)n;
}

static int entry_valid(const uint8_t *entry, size_t n)
{
    size_t checked;
    if (n >= 24 && !memcmp(entry, LIT("_SM3_")) && entry[6] >= 24 && entry[6] <= n)
        checked = n;
    else if (n >= 31 && !memcmp(entry, LIT("_SM_")) && !memcmp(entry + 16, LIT("_DMI_")) &&
             entry[5] >= 31 && entry[5] <= n)
        checked = entry[5];
    else
        return 0;
    unsigned sum = 0;
    for (size_t i = 0; i < checked; i++)
        sum += entry[i];
    return !(sum & 255);
}

static int bios_table(struct dmi_reader *r)
{
    uint8_t entry[ENTRY_MAX];
    for (off_t at = BIOS_START; at < BIOS_END; at += BIOS_PARAGRAPH) {
        if (read_at(r->fd, entry, BIOS_PARAGRAPH, at) != BIOS_PARAGRAPH)
            return -EIO;
        if (memcmp(entry, LIT("_SM")) != 0)
            continue;
        if (read_at(r->fd, entry, sizeof entry, at) != sizeof entry ||
            !entry_valid(entry, sizeof entry))
            return -EINVAL;
        int wide = entry[3] == '3';
        uint64_t address = wide ? le64(entry + 16) : le32(entry + 24);
        size_t n = wide ? le32(entry + 12) : entry[22] | (unsigned)entry[23] << 8;
        if (address > (uint64_t)INT64_MAX - n)
            return -EFBIG;
        r->offset = (off_t)address;
        r->left = n;
        return 0;
    }
    return -ENOENT;
}

static int open_dmi(struct dmi_reader *r, char error[192])
{
    static const char prefix[] = "failed to open dmi/smbios stream: ";
    uint8_t entry[ENTRY_MAX];
    const char *path = DMI_TABLES "smbios_entry_point";
    int n = read_file(path, entry, sizeof entry);
    if (n == -ENOENT) {
        path = "/dev/mem";
        r->fd = open(path, O_RDONLY | O_CLOEXEC);
        if (r->fd >= 0) {
            n = bios_table(r);
            if (n < 0) {
                close(r->fd);
                fmt(error, 192, "%s%s", prefix,
                    n == -ENOENT ? "no SMBIOS entry point found in memory" : go_errno_text(-n));
            }
            return n;
        }
        n = -errno;
    } else if (n >= 0) {
        if (!entry_valid(entry, (size_t)n)) {
            fmt(error, 192, "%sinvalid SMBIOS entry point", prefix);
            return -1;
        }
        path = DMI_TABLES "DMI";
        r->fd = open(path, O_RDONLY | O_CLOEXEC);
        if (r->fd >= 0) {
            r->left = UINT32_MAX;
            return 0;
        }
        n = -errno;
    }
    fmt(error, 192, "%sopen %s: %s", prefix, path, go_errno_text(-n));
    return n;
}

static int dmi_byte(struct dmi_reader *r)
{
    if (r->pos == r->end) {
        size_t cap = r->left < sizeof r->buf ? r->left : sizeof r->buf;
        ssize_t n = read_at(r->fd, r->buf, cap, r->offset);
        if (n <= 0)
            return -1;
        r->offset += n;
        r->left -= (size_t)n;
        r->pos = 0;
        r->end = (size_t)n;
    }
    return r->buf[r->pos++];
}

static int dmi_strings(struct dmi_reader *r, unsigned serial, struct json_w *w, int *count)
{
    unsigned index = 1;
    int previous = -1;
    size_t len = 0, trimmed = 0;
    for (int c; (c = dmi_byte(r)) >= 0; previous = c) {
        if (c) {
            if (index == serial && (len || !ascii_is_space(c))) {
                if (len < sizeof localapi_posture_serial)
                    localapi_posture_serial[len] = (char)c;
                if (len <= sizeof localapi_posture_serial)
                    len++;
                if (!ascii_is_space(c))
                    trimmed = len;
            }
        } else {
            if (!previous)
                return 0;
            if (index == serial && trimmed) {
                if (!(*count)++) {
                    json_key(w, "SerialNumbers");
                    json_arr(w);
                }
                if (trimmed <= sizeof localapi_posture_serial)
                    json_str(w, localapi_posture_serial, trimmed);
                else
                    w->overflow = 1;
            }
            if (index <= UINT8_MAX)
                index++;
        }
    }
    return -1;
}

static int dmi_record(struct dmi_reader *r, struct json_w *w, int *count)
{
    int type = dmi_byte(r), len = dmi_byte(r), index = 0;
    if (type < 0 || len < DMI_FORMAT_MIN)
        return -1;
    for (int i = 2; i < len; i++) {
        int c = dmi_byte(r);
        if (c < 0)
            return -1;
        if (type >= 1 && type <= 3 && i == DMI_SERIAL_OFFSET)
            index = c;
    }
    return dmi_strings(r, (unsigned)index, w, count) ? -1 : type;
}

static const char *serial_numbers(struct json_w *w, char error[192])
{
    struct dmi_reader reader = {0};
    if (open_dmi(&reader, error))
        return error;
    struct json_w before = *w;
    int count = 0, type;
    do {
        type = dmi_record(&reader, w, &count);
    } while (type >= 0 && type != DMI_END);
    close(reader.fd);
    if (type == DMI_END) {
        if (count)
            json_arr_end(w);
        return NULL;
    }
    *w = before;
    return "failed to decode dmi/smbios structures: unexpected EOF";
}

struct hwaddrs {
    size_t count;
    char text[HWADDRS_MAX][3 * HWADDR_MAX];
};
static struct hwaddrs localapi_posture_addrs[2];
static unsigned localapi_posture_last;

static int is_hwaddr(unsigned type, const uint8_t *p, size_t n)
{
    /* Go net.Interface does not expose all-zero addresses or IP tunnel endpoints. */
    if (!n || n > HWADDR_MAX ||
        (n == 4 && (type == ARP_TUNNEL || type == ARP_SIT || type == ARP_IPGRE)) ||
        (n == 16 && (type == ARP_TUNNEL6 || type == ARP_IP6GRE)))
        return 0;
    for (size_t i = 0; i < n; i++)
        if (p[i])
            return 1;
    return 0;
}

static void insert_hwaddr(struct hwaddrs *out, const uint8_t *p, size_t n)
{
    char text[3 * HWADDR_MAX];
    for (size_t i = 0; i < n; i++) {
        hex_encode(text + 3 * i, p + i, 1);
        text[3 * i + 2] = ':';
    }
    text[3 * n - 1] = 0;
    size_t i = 0;
    while (i < out->count && strcmp(out->text[i], text) < 0)
        i++;
    if (i == HWADDRS_MAX || (i < out->count && !strcmp(out->text[i], text)))
        return;
    if (out->count < HWADDRS_MAX)
        out->count++;
    memmove(out->text + i + 1, out->text + i, (out->count - i - 1) * sizeof *out->text);
    memcpy(out->text[i], text, 3 * n);
}

static int link_hwaddr(struct nlmsghdr *h, void *ctx)
{
    if (h->nlmsg_type != RTM_NEWLINK || h->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifinfomsg)))
        return EPROTO;
    const struct ifinfomsg *i = NLMSG_DATA(h);
    if (i->ifi_flags & IFF_LOOPBACK)
        return 0;
    size_t remaining;
    for (const struct rtattr *a = netlink_attrs(h, sizeof *i, &remaining); RTA_OK(a, remaining);
         a = RTA_NEXT(a, remaining))
        if (a->rta_type == IFLA_ADDRESS && is_hwaddr(i->ifi_type, RTA_DATA(a), RTA_PAYLOAD(a)))
            insert_hwaddr(ctx, RTA_DATA(a), RTA_PAYLOAD(a));
    return remaining ? EPROTO : 0;
}

static void hardware_addresses(struct json_w *w)
{
    unsigned scratch = localapi_posture_last ^ 1u;
    struct hwaddrs *addrs = &localapi_posture_addrs[scratch];
    addrs->count = 0;
    if (netlink_dump(RTM_GETLINK, sizeof(struct ifinfomsg), link_hwaddr, addrs))
        return;
    if (addrs->count)
        localapi_posture_last = scratch;
    else
        addrs = &localapi_posture_addrs[localapi_posture_last];
    if (!addrs->count)
        return;
    json_key(w, "IfaceHardwareAddrs");
    json_arr(w);
    for (size_t i = 0; i < addrs->count; i++)
        json_str(w, addrs->text[i], strlen(addrs->text[i]));
    json_arr_end(w);
}

static int posture_enabled(void)
{
    char policy[24];
    if (ipn_policy_string(IPN_POLICY_POSTURE_CHECKING, policy, sizeof policy)) {
        if (!strcmp(policy, "always"))
            return 1;
        if (!strcmp(policy, "never"))
            return 0;
    }
    return ipn_current_prefs()->posture_checking;
}

void localapi_c2n_posture_identity(const struct localapi_c2n_req *q, struct localapi_c2n_res *r)
{
    struct json_w *w = localapi_c2n_json(r);
    json_obj(w);
    if (posture_enabled()) {
        char error[192], value[5];
        health_update(HEALTH_POSTURE_SERIAL, serial_numbers(w, error));
        if (localapi_c2n_form(q, "hwaddrs", value, sizeof value) && !strcmp(value, "true"))
            hardware_addresses(w);
    } else
        json_key_bool(w, "PostureDisabled", 1);
    json_obj_end(w);
    localapi_c2n_json_end(r);
}
