/* Resolve kubeconfig YAML before applying the CLI's updates. */
#define _GNU_SOURCE
#include "cli/cli_kube_yaml.h"
#include "base/lit.h"
#include "cli/cli_kube_scalar.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <yaml.h>

enum {
    KUBE_YAML_DEPTH = 128,
    KUBE_YAML_NODES = 65536,
    KUBE_YAML_ANCHORS_ALIASES = 1024,
    KUBE_YAML_VISITS = 262144,
    KUBE_YAML_SCALAR_BYTES = 4 * 1024 * 1024
};

void *cli_kube_yaml_buffer(size_t length)
{
    void *buffer = mmap(NULL, length, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return buffer == MAP_FAILED ? NULL : buffer;
}

void cli_kube_yaml_release(void *buffer, size_t length)
{
    if (buffer && length)
        munmap(buffer, length);
}

static int within_yaml_limits(const char *input, size_t length)
{
    yaml_parser_t parser;
    if (!yaml_parser_initialize(&parser))
        return 0;
    yaml_parser_set_input_string(&parser, (const unsigned char *)input, length);
    unsigned depth = 0, nodes = 0, references = 0;
    int done = 0;
    yaml_event_t event;
    while (yaml_parser_parse(&parser, &event)) {
        switch (event.type) {
        case YAML_MAPPING_START_EVENT:
            references += event.data.mapping_start.anchor != NULL;
            ++nodes;
            ++depth;
            break;
        case YAML_SEQUENCE_START_EVENT:
            references += event.data.sequence_start.anchor != NULL;
            ++nodes;
            ++depth;
            break;
        case YAML_MAPPING_END_EVENT:
        case YAML_SEQUENCE_END_EVENT:
            --depth;
            break;
        case YAML_SCALAR_EVENT:
            references += event.data.scalar.anchor != NULL;
            ++nodes;
            break;
        case YAML_ALIAS_EVENT:
            ++references;
            ++nodes;
            break;
        default:
            break;
        }
        done = event.type == YAML_DOCUMENT_END_EVENT || event.type == YAML_STREAM_END_EVENT;
        yaml_event_delete(&event);
        if (done || depth > KUBE_YAML_DEPTH || nodes > KUBE_YAML_NODES ||
            references > KUBE_YAML_ANCHORS_ALIASES)
            break;
    }
    yaml_parser_delete(&parser);
    return done;
}

static int read_document(yaml_document_t *doc, const char *input, size_t length)
{
    yaml_parser_t parser;
    if (!within_yaml_limits(input, length) || !yaml_parser_initialize(&parser))
        return 0;
    yaml_parser_set_input_string(&parser, (const unsigned char *)input, length);
    int ok = yaml_parser_load(&parser, doc);
    yaml_parser_delete(&parser);
    return ok;
}

struct yaml_syntax {
    /* Libyaml keeps the target ID at an alias site. Record which mapping edges
     * were aliases, because Go treats those differently in merge syntax. */
    uint64_t alias_edges[KUBE_YAML_ANCHORS_ALIASES];
    size_t alias_count;
};

struct collection {
    int map;
    unsigned children;
};

static uint64_t edge_id(int map, unsigned child)
{
    return (uint64_t)(unsigned)map << 32 | child;
}

static int compare_edges(const void *a, const void *b)
{
    uint64_t left = *(const uint64_t *)a, right = *(const uint64_t *)b;
    return (left > right) - (left < right);
}

static void preserve_string(yaml_node_t *node, const yaml_char_t *tag)
{
    if (!tag)
        return;
    const char *name = (const char *)tag;
    /* Libyaml gives implicit and explicitly tagged strings the same document tag.
     * The non-specific tag is a string, except in go-yaml's merge syntax. */
    if (!strcmp(name, "!") && IS_LIT(node->data.scalar.value, node->data.scalar.length, "<<"))
        node->data.scalar.style = YAML_PLAIN_SCALAR_STYLE;
    else if ((!strcmp(name, YAML_STR_TAG) || !strcmp(name, "!")) &&
             node->data.scalar.style == YAML_PLAIN_SCALAR_STYLE)
        node->data.scalar.style = YAML_DOUBLE_QUOTED_SCALAR_STYLE;
}

static int read_syntax(struct yaml_syntax *syntax, yaml_document_t *doc, const char *input,
                       size_t length)
{
    yaml_parser_t parser;
    if (!yaml_parser_initialize(&parser))
        return 0;
    yaml_parser_set_input_string(&parser, (const unsigned char *)input, length);
    struct collection stack[KUBE_YAML_DEPTH] = {0};
    unsigned depth = 0;
    int index = 0, done = 0;
    yaml_event_t event;
    while (!done && yaml_parser_parse(&parser, &event)) {
        struct collection *parent = depth ? &stack[depth - 1] : NULL;
        switch (event.type) {
        case YAML_SCALAR_EVENT:
            preserve_string(yaml_document_get_node(doc, ++index), event.data.scalar.tag);
            if (parent)
                ++parent->children;
            break;
        case YAML_ALIAS_EVENT:
            if (parent && parent->map)
                syntax->alias_edges[syntax->alias_count++] = edge_id(parent->map, parent->children);
            if (parent)
                ++parent->children;
            break;
        case YAML_MAPPING_START_EVENT:
        case YAML_SEQUENCE_START_EVENT:
            ++index;
            if (parent)
                ++parent->children;
            stack[depth++] =
                (struct collection){.map = event.type == YAML_MAPPING_START_EVENT ? index : 0};
            break;
        case YAML_MAPPING_END_EVENT:
        case YAML_SEQUENCE_END_EVENT:
            --depth;
            break;
        default:
            break;
        }
        done = event.type == YAML_DOCUMENT_END_EVENT || event.type == YAML_STREAM_END_EVENT;
        yaml_event_delete(&event);
    }
    yaml_parser_delete(&parser);
    qsort(syntax->alias_edges, syntax->alias_count, sizeof *syntax->alias_edges, compare_edges);
    return done;
}

struct yaml_resolver {
    yaml_document_t *source, *target;
    const struct yaml_syntax *syntax;
    size_t copied;
    unsigned remaining;
    int too_large;
};

static int is_alias(const struct yaml_resolver *r, int map, unsigned child)
{
    uint64_t edge = edge_id(map, child);
    return bsearch(&edge, r->syntax->alias_edges, r->syntax->alias_count, sizeof edge,
                   compare_edges) != NULL;
}

static int merge_key(const yaml_node_t *node)
{
    return IS_LIT(node->data.scalar.value, node->data.scalar.length, "<<") &&
        ((node->data.scalar.style == YAML_PLAIN_SCALAR_STYLE &&
          (!strcmp((const char *)node->tag, YAML_STR_TAG) ||
           !strcmp((const char *)node->tag, "!"))) ||
         !strcmp((const char *)node->tag, "tag:yaml.org,2002:merge"));
}

static int compare_key_text(yaml_document_t *doc, int a, int b)
{
    const yaml_node_t *left = yaml_document_get_node(doc, a);
    const yaml_node_t *right = yaml_document_get_node(doc, b);
    size_t l = left->data.scalar.length, r = right->data.scalar.length;
    int order = memcmp(left->data.scalar.value, right->data.scalar.value, l < r ? l : r);
    if (order)
        return order;
    if (l != r)
        return (l > r) - (l < r);
    return strcmp((const char *)left->tag, (const char *)right->tag);
}

static int compare_pairs(const void *a, const void *b, void *context)
{
    const yaml_node_pair_t *left = a, *right = b;
    yaml_document_t *doc = context;
    const yaml_node_t *lkey = yaml_document_get_node(doc, left->key);
    const yaml_node_t *rkey = yaml_document_get_node(doc, right->key);
    int order = cli_kube_yaml_key_order(lkey, rkey);
    if (!order)
        order = strcmp((const char *)lkey->tag, (const char *)rkey->tag);
    /* Values are allocated in source order, including values inherited from merges. */
    return order ? order : (left->value > right->value) - (left->value < right->value);
}

void cli_kube_yaml_sort(yaml_document_t *doc, int map)
{
    yaml_node_t *node = yaml_document_get_node(doc, map);
    yaml_node_pair_t *pairs = node->data.mapping.pairs.start;
    qsort_r(pairs, (size_t)(node->data.mapping.pairs.top - pairs), sizeof *pairs, compare_pairs,
            doc);
}

static void collapse_pairs(yaml_document_t *doc, int map)
{
    cli_kube_yaml_sort(doc, map);
    yaml_node_t *node = yaml_document_get_node(doc, map);
    yaml_node_pair_t *out = node->data.mapping.pairs.start;
    for (const yaml_node_pair_t *p = out; p != node->data.mapping.pairs.top; p++) {
        if (out != node->data.mapping.pairs.start && !compare_key_text(doc, out[-1].key, p->key))
            --out;
        *out++ = *p;
    }
    node->data.mapping.pairs.top = out;
}

static int copy_node(struct yaml_resolver *r, int index, unsigned depth);
static int copy_scalar(struct yaml_resolver *r, const yaml_node_t *node, int key);
static int apply_mapping(struct yaml_resolver *r, int index, int target, unsigned depth);

static int apply_merge(struct yaml_resolver *r, int index, int target, unsigned depth, int alias)
{
    const yaml_node_t *source = yaml_document_get_node(r->source, index);
    if (source->type == YAML_MAPPING_NODE)
        return apply_mapping(r, index, target, depth);
    if (alias || source->type != YAML_SEQUENCE_NODE || !depth || !r->remaining)
        return 0;
    --r->remaining;
    /* Go applies sequence members backwards so the first one wins. */
    for (const int *i = source->data.sequence.items.top; i != source->data.sequence.items.start;)
        if (!apply_mapping(r, *--i, target, depth - 1))
            return 0;
    return 1;
}

static int apply_mapping(struct yaml_resolver *r, int index, int target, unsigned depth)
{
    const yaml_node_t *source = yaml_document_get_node(r->source, index);
    if (source->type != YAML_MAPPING_NODE || !depth || !r->remaining)
        return 0;
    --r->remaining;
    unsigned child = 0;
    for (const yaml_node_pair_t *p = source->data.mapping.pairs.start;
         p != source->data.mapping.pairs.top; p++, child += 2) {
        const yaml_node_t *key = yaml_document_get_node(r->source, p->key);
        if (key->type != YAML_SCALAR_NODE)
            return 0;
        if (merge_key(key) && !is_alias(r, index, child)) {
            if (!apply_merge(r, p->value, target, depth - 1, is_alias(r, index, child + 1)))
                return 0;
            continue;
        }
        int k = copy_scalar(r, key, 1);
        int v = copy_node(r, p->value, depth - 1);
        if (!k || !v || !yaml_document_append_mapping_pair(r->target, target, k, v))
            return 0;
    }
    return 1;
}

static int copy_sequence(struct yaml_resolver *r, const yaml_node_t *node, unsigned depth)
{
    int seq = yaml_document_add_sequence(r->target, NULL, YAML_BLOCK_SEQUENCE_STYLE);
    if (!seq)
        return 0;
    for (const int *i = node->data.sequence.items.start; i != node->data.sequence.items.top; i++) {
        int item = copy_node(r, *i, depth - 1);
        if (!item || !yaml_document_append_sequence_item(r->target, seq, item))
            return 0;
    }
    return seq;
}

static int copy_scalar(struct yaml_resolver *r, const yaml_node_t *node, int key)
{
    if (node->data.scalar.length > KUBE_YAML_SCALAR_BYTES - r->copied) {
        r->too_large = 1;
        return 0;
    }
    if (!r->remaining)
        return 0;
    --r->remaining;
    r->copied += node->data.scalar.length;
    return cli_kube_scalar_copy(r->target, node, key);
}

static int copy_node(struct yaml_resolver *r, int index, unsigned depth)
{
    if (!depth || !r->remaining)
        return 0;
    const yaml_node_t *node = yaml_document_get_node(r->source, index);
    if (node->type == YAML_MAPPING_NODE) {
        int map = yaml_document_add_mapping(r->target, NULL, YAML_BLOCK_MAPPING_STYLE);
        if (!map || !apply_mapping(r, index, map, depth))
            return 0;
        collapse_pairs(r->target, map);
        return map;
    }
    if (node->type == YAML_SEQUENCE_NODE) {
        --r->remaining;
        return copy_sequence(r, node, depth);
    }
    return copy_scalar(r, node, 0);
}

static int json_compatible(yaml_document_t *doc, int index)
{
    const yaml_node_t *node = yaml_document_get_node(doc, index);
    if (node->type == YAML_MAPPING_NODE) {
        for (const yaml_node_pair_t *p = node->data.mapping.pairs.start;
             p != node->data.mapping.pairs.top; p++) {
            if (!cli_kube_scalar_json_compatible(yaml_document_get_node(doc, p->key)) ||
                !json_compatible(doc, p->value))
                return 0;
        }
    } else if (node->type == YAML_SEQUENCE_NODE) {
        for (const int *i = node->data.sequence.items.start; i != node->data.sequence.items.top;
             i++)
            if (!json_compatible(doc, *i))
                return 0;
    } else
        return cli_kube_scalar_json_compatible(node);
    return 1;
}

enum kube_yaml_result cli_kube_yaml_read(yaml_document_t *doc, const char *input, size_t length)
{
    yaml_document_t source;
    if (!read_document(&source, input, length))
        return KUBE_YAML_INVALID;
    struct yaml_syntax syntax = {.alias_count = 0};
    int ok = yaml_document_initialize(doc, NULL, NULL, NULL, 1, 1);
    struct yaml_resolver resolver = {
        .source = &source, .target = doc, .syntax = &syntax, .remaining = KUBE_YAML_VISITS};
    if (ok && yaml_document_get_root_node(&source)) {
        ok = read_syntax(&syntax, &source, input, length) &&
            copy_node(&resolver, 1, KUBE_YAML_DEPTH) && json_compatible(doc, 1);
        if (!ok)
            yaml_document_delete(doc);
    }
    yaml_document_delete(&source);
    if (resolver.too_large)
        return KUBE_YAML_TOO_LARGE;
    return ok ? KUBE_YAML_OK : KUBE_YAML_INVALID;
}
