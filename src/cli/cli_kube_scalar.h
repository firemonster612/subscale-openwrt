/* YAML 1.1 scalar types used by go-yaml v2 and its JSON bridge. */
#ifndef SUBSCALE_CLI_KUBE_SCALAR_H
#define SUBSCALE_CLI_KUBE_SCALAR_H
#include <stdint.h>
#include <yaml.h>

enum kube_scalar_type {
    KUBE_STR,
    KUBE_NULL,
    KUBE_TRUE,
    KUBE_FALSE,
    KUBE_INT,
    KUBE_UINT,
    KUBE_FLOAT,
    KUBE_TIMESTAMP,
    KUBE_BINARY,
    KUBE_INVALID
};

struct kube_scalar {
    enum kube_scalar_type type;
    union {
        int64_t integer;
        uint64_t unsigned_integer;
        double number;
    };
};

struct kube_scalar cli_kube_scalar_resolve(const char *text, size_t length, const char *tag);
struct kube_scalar cli_kube_scalar_of(const yaml_node_t *node);
/* Decodes into a buffer of at least length bytes. SIZE_MAX indicates invalid base64. */
size_t cli_kube_scalar_binary(const yaml_node_t *node, unsigned char *out);
int cli_kube_scalar_string(yaml_document_t *doc, const char *text);
int cli_kube_scalar_copy(yaml_document_t *doc, const yaml_node_t *node, int key);
int cli_kube_scalar_json_compatible(const yaml_node_t *node);
#endif
