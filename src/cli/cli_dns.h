/* Shared JSON views and resolver rendering for DNS diagnostics. */
#ifndef SUBSCALE_CLI_DNS_H
#define SUBSCALE_CLI_DNS_H
#include "cli/cli_json.h"
#include "dns/dns_limits.h"
#include <stddef.h>
#include <stdint.h>
enum cli_dns_format {
    CLI_DNS_TEXT,
    CLI_DNS_JSON
};
struct json_w;
void cli_dns_resolvers_json(struct json_w *w, struct cli_json_view list);
/* What `dns status` prints: --all adds the debugging sections. */
enum cli_dns_detail {
    CLI_DNS_QUERY,
    CLI_DNS_BASIC,
    CLI_DNS_ALL
};
void cli_dns_resolver_text(struct cli_json_view resolver, enum cli_dns_detail detail);
void cli_dns_status_text(struct cli_json_view data, enum cli_dns_detail detail);
struct cli_dns_result {
    const char *name, *type;
    struct cli_json_view resolvers;
    const uint8_t *wire;
    size_t len;
    char *body;
};
/* GoString for an OPT or SVCB parameter can expand four wire bytes to 52 text
 * bytes. Include room for named parameters and an escaped target. */
enum {
    CLI_DNS_RECORD_MAX = DNS_MAX_ANSWER * 13 + 1536
};
/* One decoded record shares the scratch buffer with its DNS message. */
struct cli_dns_query_scratch {
    uint8_t wire[DNS_MAX_ANSWER];
    char body[CLI_DNS_RECORD_MAX];
};
struct cli_dns_answer {
    char name[256], type[16], class[16];
    unsigned ttl;
    const char *body;
};
/* Returns an error string, or NULL on success. Body is valid until the next read. */
const char *cli_dns_answer_read(const struct cli_dns_result *r, size_t *pos,
                                struct cli_dns_answer *a);
int cli_dns_print_query(const struct cli_dns_result *r, enum cli_dns_format format);
#endif
