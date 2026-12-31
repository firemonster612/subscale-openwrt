/* Exercise kubeconfig merge through the YAML-in, YAML-out interface. */
#include "../support/check.h"
#include "cli/cli_kube.h"
#include <string.h>

static void merge_inherited_config(void)
{
    const char input[] = "clusters: [{name: overridden}]\n"
                         "<<: {apiVersion: v1, kind: Config, clusters: [{name: old}]}\n";
    char actual[512];
    size_t n = cli_kubeconfig_merge(input, sizeof input - 1, "proxy.tail.test",
                                    "https://proxy.tail.test", actual, sizeof actual - 1);
    CHECK(n);
    actual[n] = 0;
    CHECK(strstr(actual, "name: old\n"));
    CHECK(!strstr(actual, "name: overridden\n"));
}

static void rejects_large_documents(void)
{
    const char prefix[] = "apiVersion: v1\nkind: Config\nextra: ";
    static char input[sizeof prefix + 2 * 65536 + 2];
    static char output[300 * 1024];
    memcpy(input, prefix, sizeof prefix - 1);
    char *start = input + sizeof prefix - 1;
    memset(start, '[', 129);
    memset(start + 129, ']', 129);
    CHECK(!cli_kubeconfig_merge(input, (size_t)(start - input) + 258, "peer", "https://peer",
                                output, sizeof output));

    char *p = start;
    *p++ = '[';
    for (unsigned i = 0; i < 65536; i++) {
        *p++ = 'a';
        *p++ = ',';
    }
    *p++ = ']';
    CHECK(!cli_kubeconfig_merge(input, (size_t)(p - input), "peer", "https://peer", output,
                                sizeof output));

    p = start;
    memcpy(p, "[&a a,", 6);
    p += 6;
    for (unsigned i = 0; i < 1024; i++) {
        memcpy(p, "*a,", 3);
        p += 3;
    }
    *p++ = ']';
    CHECK(!cli_kubeconfig_merge(input, (size_t)(p - input), "peer", "https://peer", output,
                                sizeof output));
}

int main(void)
{
    const char input[] = "apiVersion: v1\n"
                         "kind: Config\n"
                         "clusters:\n"
                         "- name: old\n"
                         "  cluster: {server: https://old.example}\n"
                         "- name: proxy.tail.test\n"
                         "  cluster: {server: https://prev.example}\n"
                         "contexts: null\n"
                         "users: [{name: tailscale-auth, user: {token: old}}]\n"
                         "current-context: old\n"
                         "extension: !!str on\n";
    const char expected[] = "apiVersion: v1\n"
                            "clusters:\n"
                            "- cluster:\n"
                            "    server: https://old.example\n"
                            "  name: old\n"
                            "- cluster:\n"
                            "    server: https://proxy.tail.test\n"
                            "  name: proxy.tail.test\n"
                            "contexts:\n"
                            "- context:\n"
                            "    cluster: proxy.tail.test\n"
                            "    user: tailscale-auth\n"
                            "  name: proxy.tail.test\n"
                            "current-context: proxy.tail.test\n"
                            "extension: \"on\"\n"
                            "kind: Config\n"
                            "users:\n"
                            "- name: tailscale-auth\n"
                            "  user:\n"
                            "    token: unused\n";
    const char name[] = "proxy.tail.test", server[] = "https://proxy.tail.test";
    char actual[sizeof expected];
    size_t n = cli_kubeconfig_merge(input, sizeof input - 1, name, server, actual, sizeof actual);
    CHECK(n == sizeof expected - 1);
    CHECK(!memcmp(actual, expected, n));
    const char invalid[] = "apiVersion: v1\nkind: Pod\n";
    CHECK(!cli_kubeconfig_merge(invalid, sizeof invalid - 1, name, server, actual, sizeof actual));
    const char scalar[] = "!!str null\n";
    CHECK(!cli_kubeconfig_merge(scalar, sizeof scalar - 1, name, server, actual, sizeof actual));
    CHECK(cli_kubeconfig_merge(input, sizeof input - 1, name, server, actual, 2) == SIZE_MAX);
    merge_inherited_config();
    rejects_large_documents();
    return 0;
}
