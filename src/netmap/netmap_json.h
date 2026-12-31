/* JSON representations of the published tailcfg data, used by LocalAPI. */
#ifndef SUBSCALE_NETMAP_JSON_H
#define SUBSCALE_NETMAP_JSON_H
#include "netmap/netmap.h"
#include "proto/json_write.h"

/* NodeView retains nil capability slices. Node.Clone uses []. */
void netmap_json_node_view(struct json_w *w, const struct netmap *m, const struct nm_node *node);
/* PacketFilterRules, and one of its elements; a rule without its JSON overflows w. */
void netmap_json_filter_rules(struct json_w *w, const struct netmap *m);
void netmap_json_filter_rule(struct json_w *w, const struct netmap *m,
                             const struct nm_filter_rule *r);
void netmap_json_node(struct json_w *w, const struct netmap *m, const struct nm_node *node);
int netmap_json_user_cmp(int64_t a, int64_t b);
void netmap_json_display_messages(struct json_w *w, const struct netmap *m);
void netmap_json_user(struct json_w *w, const struct netmap *m, const struct nm_user *user);
void netmap_json_dns(struct json_w *w, const struct netmap *m, const struct nm_dns *dns);
void netmap_json_derp_region(struct json_w *w, const struct netmap *m,
                             const struct nm_region *region);
/* NetworkMap sections for debug netmaps and the netmap cache: the DERPMap (null for none),
 * the SSHPolicy, and the members from DisplayMessages to DomainAuditLogID. */
void netmap_json_derp(struct json_w *w, const struct netmap *m, const struct nm_derp *d);
void netmap_json_ssh(struct json_w *w, const struct netmap *m);
void netmap_json_misc(struct json_w *w, const struct netmap *m);
/* NetworkMap.TKAHead as a JSON string; m may be NULL. */
void netmap_json_tka_head(struct json_w *w, const struct netmap *m);
/* A string list, a prefix list (with or without /bits) and a time, as tailcfg
 * encodes them; a list neither present nor non-nil is null. */
void netmap_json_texts(struct json_w *w, const struct netmap *m, struct nm_text_list list);
enum netmap_prefix_form {
    NETMAP_PREFIX_BARE, /* the address alone */
    NETMAP_PREFIX_BITS  /* address/bits */
};
void netmap_json_prefixes(struct json_w *w, const struct netmap *m, struct nm_prefix_list list,
                          enum netmap_prefix_form form);
void netmap_json_time(struct json_w *w, const char *key, const struct gotime *time);
/* ipnstate's deprecated "Capabilities": a marker, then the CapMap keys in order; nothing
 * for an empty CapMap. */
void netmap_json_caps_deprecated(struct json_w *w, const struct netmap *m, const struct nm_node *n);
#endif
