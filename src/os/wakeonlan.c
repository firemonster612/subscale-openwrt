/* Send the reference's broadcast magic packets and report successful interfaces.
 * After Tailscale feature/wakeonlan. Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#define _DEFAULT_SOURCE
#include "os/wakeonlan.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/hex.h"
#include "base/netaddr.h"
#include "base/netlink.h"
#include "base/url.h"
#include "os/netmon_internal.h"
#include "proto/json_write.h"
#include <errno.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>
#ifdef __GLIBC__
#include <asm-generic/socket.h>
#endif

enum {
    MAC_BYTES = 6,
    MAGIC_REPEATS = 16
};

struct wol_form {
    const char *text[2];
    size_t len[2], at;
    unsigned field;
};

struct wol_reply {
    const struct netmon_state *interfaces;
    char *error_body;
    struct json_w errors;
    unsigned sent[NETMON_MAX_LINKS];
};

/* net.ParseMAC accepts EUI-48, EUI-64 and 20-byte IPoIB. Only EUI-48 can wake a host. */
static int parse_mac(const char *text, uint8_t mac[MAC_BYTES])
{
    size_t n = strlen(text);
    if (n < 5)
        return -1;
    unsigned group = text[4] == '.' ? 4 : 2;
    char sep = text[group];
    if ((group == 4 ? sep != '.' : sep != ':' && sep != '-') || (n + 1) % (group + 1))
        return -1;
    size_t bytes = (n + 1) / (group + 1) * (group / 2);
    if (bytes != MAC_BYTES && bytes != 8 && (bytes != 20 || group == 4))
        return -1;
    for (size_t i = 0; i < bytes; i += group / 2) {
        uint8_t parsed[2];
        if (hex_decode(parsed, text, group) || (text[group] && text[group] != sep))
            return -1;
        if (i < MAC_BYTES)
            memcpy(mac + i, parsed, group / 2);
        if (text[group])
            text += group + 1;
    }
    return (int)bytes;
}

static int next_mac(struct wol_form *form, char text[WAKEONLAN_MAC_TEXT])
{
    while (form->field < 2) {
        unsigned i = form->field;
        int rc =
            url_form_next(form->text[i], form->len[i], &form->at, "mac", text, WAKEONLAN_MAC_TEXT);
        if (rc)
            return rc;
        form->field++;
        form->at = 0;
    }
    return 0;
}

static const char *broadcast_connect(int fd, const struct sockaddr_in *local)
{
    const int yes = 1;
    const struct sockaddr_in remote = {.sin_family = AF_INET, .sin_addr.s_addr = INADDR_BROADCAST};
    if (fd < 0)
        return "socket";
    if (setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &yes, sizeof yes))
        return "setsockopt";
    if (bind(fd, (const struct sockaddr *)local, sizeof *local))
        return "bind";
    return connect(fd, (const struct sockaddr *)&remote, sizeof remote) ? "connect" : NULL;
}

static void magic_packet(const uint8_t mac[MAC_BYTES], struct netaddr *ip, char error[128])
{
    uint8_t packet[MAC_BYTES * (1 + MAGIC_REPEATS)];
    memset(packet, 0xff, MAC_BYTES);
    for (size_t i = 1; i <= MAGIC_REPEATS; i++)
        memcpy(packet + i * MAC_BYTES, mac, MAC_BYTES);
    struct sockaddr_in local = {.sin_family = AF_INET};
    memcpy(&local.sin_addr, ip->ip, sizeof local.sin_addr);
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    const char *call = broadcast_connect(fd, &local);
    if (!call && write(fd, packet, sizeof packet) == sizeof packet) {
        close(fd);
        return;
    }
    int saved = errno;
    bool writing = !call;
    if (writing) {
        socklen_t len = sizeof local;
        if (!getsockname(fd, (struct sockaddr *)&local, &len))
            ip->port = ntohs(local.sin_port);
    }
    if (fd >= 0)
        close(fd);
    char src[NETADDR_PORT_TEXT_MAX];
    netaddr_format_port(ip, src, sizeof src);
    fmt(error, 128, "%s udp %s->255.255.255.255:0: %s: %s", writing ? "write" : "dial", src,
        writing ? "write" : call, go_errno_text(saved));
}

static struct netaddr first_ipv4(const struct netmon_state *s, uint32_t index)
{
    struct netaddr first = {0};
    for (size_t i = 0; i < s->address_count; i++) {
        const struct netlink_address *a = &s->addresses[i];
        if (a->index != index || a->prefix.family != AF_INET)
            continue;
        struct netaddr ip = prefix_addr(&a->prefix);
        if (!netaddr_is_loopback(&ip) &&
            (!first.family || memcmp(ip.ip, first.ip, netaddr_ip_len(AF_INET)) < 0))
            first = ip;
    }
    return first;
}

static void remember_error(struct wol_reply *reply, size_t cap, const char *error)
{
    if (!reply->error_body) {
        char *p = mmap(NULL, cap, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) {
            reply->errors.overflow = 1;
            return;
        }
        reply->error_body = p;
        json_w_init(&reply->errors, p, cap);
        json_arr(&reply->errors);
    }
    json_str(&reply->errors, error, strlen(error));
}

static void wake(struct wol_reply *reply, size_t cap, const uint8_t mac[MAC_BYTES], int bytes)
{
    const struct netmon_state *s = reply->interfaces;
    for (size_t i = 0; i < s->link_count && !reply->errors.overflow; i++) {
        struct netaddr ip = first_ipv4(s, s->links[i].index);
        if (!ip.family)
            continue;
        char error[128] = "";
        if (bytes != MAC_BYTES)
            fmt_copy(error, sizeof error, "wol: bad MAC address");
        else
            magic_packet(mac, &ip, error);
        if (*error)
            remember_error(reply, cap, error);
        else
            reply->sent[i]++;
    }
}

static void write_sent(struct json_w *w, const struct wol_reply *reply)
{
    const char *previous = "";
    const struct netmon_state *s = reply->interfaces;
    bool started = false;
    for (;;) {
        size_t next = s ? s->link_count : 0;
        for (size_t i = 0; s && i < s->link_count; i++) {
            const char *name = s->links[i].name;
            if (reply->sent[i] && strcmp(name, previous) > 0 &&
                (next == s->link_count || strcmp(name, s->links[next].name) < 0))
                next = i;
        }
        if (!s || next == s->link_count)
            break;
        if (!started)
            json_arr(w);
        started = true;
        previous = s->links[next].name;
        for (unsigned i = 0; i < reply->sent[next]; i++)
            json_str(w, previous, strlen(previous));
    }
    if (started)
        json_arr_end(w);
    else
        json_null(w);
}

static void finish(struct json_w *w, struct wol_reply *reply)
{
    json_obj(w);
    json_key(w, "SentTo");
    write_sent(w, reply);
    json_key(w, "Errors");
    if (!reply->interfaces)
        json_raw(w, "[\"no interface state\"]", sizeof "[\"no interface state\"]" - 1);
    else if (!reply->error_body)
        json_null(w);
    else {
        json_arr_end(&reply->errors);
        json_raw(w, reply->error_body, reply->errors.len);
        munmap(reply->error_body, reply->errors.cap);
    }
    w->overflow |= reply->errors.overflow;
    json_obj_end(w);
}

enum wakeonlan_status wakeonlan_one(struct json_w *w, const char *mac)
{
    uint8_t parsed[MAC_BYTES];
    int bytes = parse_mac(mac, parsed);
    if (bytes < 0)
        return WAKEONLAN_BAD_MAC;
    struct wol_reply reply = {.interfaces = netmon_current_state()};
    if (!reply.interfaces)
        return WAKEONLAN_NO_INTERFACES;
    wake(&reply, w->cap, parsed, bytes);
    finish(w, &reply);
    return WAKEONLAN_OK;
}

enum wakeonlan_status wakeonlan_form(struct json_w *w, const char *body, size_t len,
                                     const char *query)
{
    struct wol_form form = {.text = {body, query}, .len = {len, strlen(query)}};
    struct wol_form check = form;
    uint8_t mac[MAC_BYTES];
    char text[WAKEONLAN_MAC_TEXT];
    for (int rc; (rc = next_mac(&check, text));)
        if (rc < 0 || parse_mac(text, mac) < 0)
            return WAKEONLAN_BAD_MAC;
    struct wol_reply reply = {.interfaces = netmon_current_state()};
    while (reply.interfaces && !reply.errors.overflow && next_mac(&form, text) > 0)
        wake(&reply, w->cap, mac, parse_mac(text, mac));
    finish(w, &reply);
    return WAKEONLAN_OK;
}
