/* Decode a bounded kubeconfig into a libyaml document with independent nodes. */
#ifndef SUBSCALE_CLI_KUBE_YAML_H
#define SUBSCALE_CLI_KUBE_YAML_H
#include <stddef.h>
#include <yaml.h>

enum kube_yaml_result {
    KUBE_YAML_INVALID,
    KUBE_YAML_OK,
    KUBE_YAML_TOO_LARGE
};

/* On success the caller owns the decoded document, including an empty document. */
enum kube_yaml_result cli_kube_yaml_read(yaml_document_t *doc, const char *input, size_t length);
int cli_kube_yaml_key_order(const yaml_node_t *left, const yaml_node_t *right);
void cli_kube_yaml_sort(yaml_document_t *doc, int map);
void *cli_kube_yaml_buffer(size_t length);
void cli_kube_yaml_release(void *buffer, size_t length);
#endif
