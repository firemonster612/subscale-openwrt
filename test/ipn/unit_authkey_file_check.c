/* Compare CLI and daemon auth-key file boundaries with the same inputs. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/scratch.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "cli/cli_up.h"
#include "ipn/ipn.h"
#include "ipn/ipn_config.h"
#include "tka/tka_authkey.h"
#include <stddef.h>
#include <string.h>
#include <unistd.h>

int main(void)
{
    CHECK(!loop_init() && !ipn_init("mem:", -1, NULL));
    static const struct {
        const char *text, *cli, *daemon;
    } cases[] = {
        {" \ttest-key\n", "test-key", "test-key"},
        {"\xc2\xa0"
         "test-key"
         "\xc2\xa0",
         "test-key",
         "\xc2\xa0"
         "test-key"
         "\xc2\xa0"},
    };
    char file[256], config[256], key[TKA_AUTHKEY_MAX + 1], json[512];
    close(scratch_file(config, sizeof config, "auth-key-file-config"));
    close(scratch_file(file, sizeof file, "auth-key-file-policies"));
    fmt(json, sizeof json, "{\"version\":\"alpha0\",\"enabled\":false,\"authKey\":\"file:%s\"}",
        file);
    write_file(config, json);
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        write_file(file, cases[i].text);
        size_t len = 0;
        CHECK(!cli_auth_key_read(file, key, &len));
        CHECK(len == strlen(cases[i].cli) && !memcmp(key, cases[i].cli, len));
        CHECK(!ipn_configure(config));
        CHECK_STR(ipn_config_authkey(), cases[i].daemon);
    }
    CHECK(!ipn_configure(NULL));
    unlink(file);
    unlink(config);
    return 0;
}
