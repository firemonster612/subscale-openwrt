/* Merge the auth proxy into a libyaml kubeconfig document.
 * Ported from Tailscale cmd/tailscale/cli/configure-kube.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "cli/cli_kube.h"
#include "cli/cli_kube_scalar.h"
#include "cli/cli_kube_yaml.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <yaml.h>

static const char kube_user[] = "tailscale-auth";

static yaml_node_pair_t *find(yaml_document_t *doc, int map, const char *key)
{
    yaml_node_t *node = yaml_document_get_node(doc, map);
    if (!node || node->type != YAML_MAPPING_NODE)
        return NULL;
    for (yaml_node_pair_t *p = node->data.mapping.pairs.top; p != node->data.mapping.pairs.start;) {
        --p;
        yaml_node_t *k = yaml_document_get_node(doc, p->key);
        if (k->type == YAML_SCALAR_NODE && k->data.scalar.length == strlen(key) &&
            !memcmp(k->data.scalar.value, key, k->data.scalar.length))
            return p;
    }
    return NULL;
}

static int scalar_text_is(const yaml_node_t *node, const char *text)
{
    return node->type == YAML_SCALAR_NODE && node->data.scalar.length == strlen(text) &&
        !memcmp(node->data.scalar.value, text, node->data.scalar.length);
}

static int get(yaml_document_t *doc, int map, const char *key)
{
    const yaml_node_pair_t *pair = find(doc, map, key);
    return pair ? pair->value : 0;
}

static int scalar_is(yaml_document_t *doc, int index, const char *text)
{
    yaml_node_t *node = yaml_document_get_node(doc, index);
    return node && node->type == YAML_SCALAR_NODE && scalar_text_is(node, text) &&
        cli_kube_scalar_of(node).type == KUBE_STR;
}

static int set(yaml_document_t *doc, int map, const char *key, int value)
{
    if (!map || !value)
        return 0;
    yaml_node_pair_t *p = find(doc, map, key);
    if (p) {
        p->value = value;
        return 1;
    }
    int k = cli_kube_scalar_string(doc, key);
    return k && yaml_document_append_mapping_pair(doc, map, k, value);
}

static int named(yaml_document_t *doc, const char *name, const char *key, int value)
{
    int entry = yaml_document_add_mapping(doc, NULL, YAML_BLOCK_MAPPING_STYLE);
    int id = cli_kube_scalar_string(doc, name);
    int ok = strcmp("name", key) < 0 ? set(doc, entry, "name", id) && set(doc, entry, key, value)
                                     : set(doc, entry, key, value) && set(doc, entry, "name", id);
    return ok ? entry : 0;
}

static int upsert(yaml_document_t *doc, const char *list, const char *name, int entry)
{
    if (!entry)
        return 0;
    int seq = yaml_document_add_sequence(doc, NULL, YAML_BLOCK_SEQUENCE_STYLE);
    if (!seq)
        return 0;
    int previous = get(doc, 1, list);
    const yaml_node_t *old = yaml_document_get_node(doc, previous);
    if (old && old->type == YAML_SEQUENCE_NODE) {
        for (const int *i = old->data.sequence.items.start; i != old->data.sequence.items.top;
             i++) {
            int item = *i;
            if (entry && scalar_is(doc, get(doc, item, "name"), name)) {
                item = entry;
                entry = 0;
            }
            if (!yaml_document_append_sequence_item(doc, seq, item))
                return 0;
        }
    }
    return (!entry || yaml_document_append_sequence_item(doc, seq, entry)) &&
        set(doc, 1, list, seq);
}

static int update(yaml_document_t *doc, const char *name, const char *server)
{
    int cluster = yaml_document_add_mapping(doc, NULL, YAML_BLOCK_MAPPING_STYLE);
    int context = yaml_document_add_mapping(doc, NULL, YAML_BLOCK_MAPPING_STYLE);
    int user = yaml_document_add_mapping(doc, NULL, YAML_BLOCK_MAPPING_STYLE);
    return set(doc, cluster, "server", cli_kube_scalar_string(doc, server)) &&
        upsert(doc, "clusters", name, named(doc, name, "cluster", cluster)) &&
        set(doc, context, "cluster", cli_kube_scalar_string(doc, name)) &&
        set(doc, context, "user", cli_kube_scalar_string(doc, kube_user)) &&
        upsert(doc, "contexts", name, named(doc, name, "context", context)) &&
        set(doc, 1, "current-context", cli_kube_scalar_string(doc, name)) &&
        set(doc, user, "token", cli_kube_scalar_string(doc, "unused")) &&
        upsert(doc, "users", kube_user, named(doc, kube_user, "user", user));
}

static int validate(yaml_document_t *doc)
{
    const yaml_node_t *root = yaml_document_get_root_node(doc);
    if (root && root->type == YAML_SCALAR_NODE && cli_kube_scalar_of(root).type == KUBE_NULL) {
        yaml_document_delete(doc);
        if (!yaml_document_initialize(doc, NULL, NULL, NULL, 1, 1))
            return 0;
        root = NULL;
    }
    if (!root)
        return yaml_document_add_mapping(doc, NULL, YAML_BLOCK_MAPPING_STYLE) &&
            set(doc, 1, "apiVersion", cli_kube_scalar_string(doc, "v1")) &&
            set(doc, 1, "kind", cli_kube_scalar_string(doc, "Config"));
    return scalar_is(doc, get(doc, 1, "apiVersion"), "v1") &&
        scalar_is(doc, get(doc, 1, "kind"), "Config");
}

struct yaml_output {
    char *buffer;
    size_t capacity, used;
    int too_large;
};

static int write_yaml(void *context, unsigned char *data, size_t length)
{
    struct yaml_output *output = context;
    if (length > output->capacity - output->used) {
        output->too_large = 1;
        return 0;
    }
    memcpy(output->buffer + output->used, data, length);
    output->used += length;
    return 1;
}

size_t cli_kubeconfig_merge(const char *input, size_t length, const char *name, const char *server,
                            char *output, size_t capacity)
{
    yaml_document_t doc;
    enum kube_yaml_result result = cli_kube_yaml_read(&doc, input, length);
    if (result != KUBE_YAML_OK)
        return result == KUBE_YAML_TOO_LARGE ? SIZE_MAX : 0;
    yaml_emitter_t emitter;
    if (!validate(&doc) || !update(&doc, name, server) || !yaml_emitter_initialize(&emitter)) {
        yaml_document_delete(&doc);
        return 0;
    }
    cli_kube_yaml_sort(&doc, 1);
    struct yaml_output buffer = {.buffer = output, .capacity = capacity};
    yaml_emitter_set_output(&emitter, write_yaml, &buffer);
    yaml_emitter_set_width(&emitter, -1);
    yaml_emitter_set_unicode(&emitter, 1);
    doc.start_implicit = doc.end_implicit = 1;
    /* yaml_emitter_dump takes ownership of the document even on failure. */
    int ok = yaml_emitter_dump(&emitter, &doc) && yaml_emitter_close(&emitter);
    yaml_emitter_delete(&emitter);
    if (buffer.too_large)
        return SIZE_MAX;
    return ok ? buffer.used : 0;
}
