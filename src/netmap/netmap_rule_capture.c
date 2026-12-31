/* Keep each filter rule's original JSON, for debug and the netmap cache, while the normal
 * parser compiles it. */
#include "netmap/netmap.h"
#include "netmap/netmap_internal.h"
#include "proto/json.h"
#include "proto/json_write.h"
#include <stddef.h>

static struct {
    struct netmap *map;
    struct json_w writer;
    nm_off rule;
    unsigned depth;
} rule_capture;
static char rule_capture_json[NETMAP_METADATA_MAX];

void netmap_rule_capture_begin(struct netmap_parse *p, nm_off rule)
{
    rule_capture.map = p->map;
    rule_capture.rule = rule;
    rule_capture.depth = p->depth;
    json_w_init(&rule_capture.writer, rule_capture_json, sizeof rule_capture_json);
    json_obj(&rule_capture.writer);
}

int netmap_rule_capture_token(struct netmap_parse *p, const struct nm_tok *k)
{
    struct netmap *m = p->map;
    if (rule_capture.map != m || !rule_capture.depth)
        return 0;
    if (p->depth < rule_capture.depth) {
        rule_capture.depth = 0;
        return 0;
    }
    struct json_w *w = &rule_capture.writer;
    if (k->truncated)
        w->overflow = 1;
    else
        json_w_token(w, k->t, k->s, k->n);
    if (p->depth == rule_capture.depth && k->t == JSON_OBJ_END) {
        struct nm_filter_rule *rule = netmap_stage(m, rule_capture.rule);
        if (!w->overflow)
            rule->rule_json = netmap_copy_string(m, w->buf, w->len);
        rule_capture.depth = 0;
    }
    return m->error != 0;
}
