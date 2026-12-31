/* A bugreport prints the innermost key of a fully rotated tailnet lock signature. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/scratch.h"
#include "../support/wrap.h"
#include "../tka/tka_fixture.h"
#include "base/fmt.h"
#include "base/log.h"
#include "base/loop.h"
#include "ipn/ipn.h"
#include "ipn/ipn_tka.h"
#include "localapi/localapi.h"
#include "localapi_client.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>
#include <unistd.h>

static struct netmap map;
static char want[72];
static int saw_key;

int __wrap_ipn_tka_active(void)
{
    return 1;
}
WRAP_STUB(ipn_tka_active);

const struct netmap *__wrap_ipn_netmap(void)
{
    return &map;
}
WRAP_STUB(ipn_netmap);

static void set_self(void)
{
    static uint8_t arena[16384];
    char json[8192], key[KEY_NODE_TEXT_MAX];
    uint8_t sig[TKA_NKS_MAX];
    struct node_public node = {.b = {1}};
    tka_fixture_keys();
    struct tka_signer signer;
    memcpy(signer.seed, tka_fixture_seed[0], sizeof signer.seed);
    memcpy(signer.pub.b, tka_fixture_pub[0], sizeof signer.pub.b);
    size_t len = tka_fixture_self_rotations(sig, &node, &signer);
    fmt_key(want, "tlpub:", signer.pub.b);
    key_node_text(key, &node);
    struct json_w w;
    json_w_init(&w, json, sizeof json);
    json_obj(&w);
    json_key(&w, "Node");
    json_obj(&w);
    json_key_u64(&w, "ID", 1);
    json_key_str(&w, "Key", key);
    json_key(&w, "KeySignature");
    json_base64(&w, sig, len, JSON_BASE64_STD);
    json_obj_end(&w);
    json_obj_end(&w);
    CHECK(!w.overflow);
    netmap_fixture(&map, arena, sizeof arena, json, w.len);
}

static void tap(const char *line, size_t len)
{
    static const char prefix[] = "user bugreport tailnet lock signature: ";
    if (len >= sizeof prefix - 1 && !memcmp(line, prefix, sizeof prefix - 1))
        saw_key = memmem(line, len, want, strlen(want)) != NULL;
}

int main(void)
{
    char dir[64], path[108], response[1024];
    scratch_dir(dir, sizeof dir, "bugreport-lock");
    fmt(path, sizeof path, "%s/api", dir);
    set_self();
    CHECK(!loop_init() && !localapi_listen(path));
    log_printf_tap(tap);
    int fd = localapi_test_dial(path, 0);
    localapi_test_until(fd, "POST /localapi/v0/bugreport HTTP/1.1\r\n\r\n", "BUG-", response,
                        sizeof response);
    CHECK(saw_key);
    close(fd);
    localapi_close();
    scratch_remove(dir);
    return 0;
}
