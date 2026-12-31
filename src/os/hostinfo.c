/* Linux hostinfo shared by the CLI and diagnostic reports.
 * After Tailscale v1.104.7. Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "os/hostinfo.h"
#include "base/ascii.h"
#include "base/feature.h"
#include "base/flag_env.h"
#include "base/fmt.h"
#include "base/line_reader.h"
#include "base/version.h"
#include "proto/json_write.h"
#include <fcntl.h>
#include <string.h>
#include <sys/utsname.h>
#include <unistd.h>

static void read_property(const char *path, char *out, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return;
    char buf[128];
    ssize_t n = read(fd, buf, sizeof buf);
    close(fd);
    const char *p = buf;
    if (n > 0) {
        size_t len = ascii_trim_space(&p, strnlen(buf, (size_t)n));
        if (len && len < cap) {
            memcpy(out, p, len);
            out[len] = 0;
        }
    }
}

static char distro[64], version[64], codename[64];

static void read_distro_info(void)
{
    int openwrt = access("/etc/openwrt_version", F_OK) == 0;
    if (openwrt)
        fmt_copy(distro, sizeof distro, "openwrt");
    int fd = open(openwrt ? "/etc/openwrt_release" : "/etc/os-release", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        struct line_reader reader = {.fd = fd};
        char line[LINE_READER_LINE_MAX];
        while (line_reader_next(&reader, line)) {
            char *value = strchr(line, '=');
            if (!value)
                continue;
            *value++ = 0;
            value += strspn(value, "\"'");
            size_t len = strlen(value);
            while (len && (value[len - 1] == '"' || value[len - 1] == '\''))
                value[--len] = 0;
            if (!strcmp(line, "ID"))
                fmt_copy(distro, sizeof distro, value);
            else if (!strcmp(line, openwrt ? "DISTRIB_RELEASE" : "VERSION_ID"))
                fmt_copy(version, sizeof version, value);
            else if (!strcmp(line, "VERSION_CODENAME"))
                fmt_copy(codename, sizeof codename, value);
        }
        close(fd);
    }
    if (!openwrt && !strcmp(distro, "debian")) {
        char debian[64] = "";
        read_property("/etc/debian_version", debian, sizeof debian);
        if (ascii_is_digit((unsigned char)debian[0]))
            fmt_copy(version, sizeof version, debian);
        else if (!*codename)
            fmt_copy(codename, sizeof codename, debian);
    }
}

static void distro_info(struct json_w *w)
{
    static int loaded;
    if (!loaded) {
        read_distro_info();
        loaded = 1;
    }
    if (*distro)
        json_key_str(w, "Distro", distro);
    if (*version)
        json_key_str(w, "DistroVersion", version);
    if (*codename)
        json_key_str(w, "DistroCodeName", codename);
}

void hostinfo_write(struct json_w *w)
{
    struct utsname u = {0};
    (void)uname(&u);
    char model[128] = "";
    json_obj(w);
    json_key_str(w, "IPNVersion", TS_VERSION_LONG);
    json_key_str(w, "OS", "linux");
    if (*u.release)
        json_key_str(w, "OSVersion", u.release);
    json_key_bool(w, "Container",
                  access("/.dockerenv", F_OK) == 0 || access("/run/.containerenv", F_OK) == 0);
    distro_info(w);
    json_key_bool(w, "Desktop", 0);
    u.nodename[strcspn(u.nodename, ".")] = 0;
    if (*u.nodename)
        json_key_str(w, "Hostname", u.nodename);
    if (flag_env_no_logs_no_support())
        json_key_bool(w, "NoLogsNoSupport", 1);
    if (*u.machine)
        json_key_str(w, "Machine", u.machine);
    read_property("/proc/sys/kernel/syno_hw_version", model, sizeof model);
    if (!*model)
        read_property("/sys/firmware/devicetree/base/model", model, sizeof model);
    if (*model)
        json_key_str(w, "DeviceModel", model);
    if (UTS_HAS_CLIENTUPDATE && flag_env_bool("TS_ALLOW_ADMIN_CONSOLE_REMOTE_UPDATE"))
        json_key_bool(w, "AllowsUpdate", 1);
    json_obj_end(w);
}
