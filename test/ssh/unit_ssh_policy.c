/* A control-sent key too long to decode does not hide the rule or action members after it:
 * ruleExpires still expires the rule and reject still rejects. */
#include "../support/check.h"
#include "base/gotime.h"
#include "base/netaddr.h"
#include "ssh/ssh_policy.h"
#include <string.h>

enum {
    LONG_KEY = 600
};
static char json[1024];

/* head, a member "<LONG_KEY bytes>":0, then tail. */
static size_t with_long_key(const char *head, const char *tail)
{
    size_t h = strlen(head), t = strlen(tail);
    CHECK(h + LONG_KEY + 4 + t < sizeof json);
    memcpy(json, head, h);
    json[h] = '"';
    memset(json + h + 1, 'k', LONG_KEY);
    memcpy(json + h + 1 + LONG_KEY, "\":0", 3);
    memcpy(json + h + 4 + LONG_KEY, tail, t + 1);
    return h + 4 + LONG_KEY + t;
}

static enum ssh_policy_outcome eval_at(const char *now, size_t n)
{
    struct ssh_policy_conn c = {.node = "", .login = "", .ssh_user = "root"};
    CHECK(!netaddr_parse(&c.src, "100.64.0.1"));
    CHECK(!gotime_parse(&c.now, now, strlen(now)));
    struct ssh_policy_result result;
    ssh_policy_eval(&result, json, n, &c);
    return result.outcome;
}

int main(void)
{
    size_t n = with_long_key("{", ",\"accept\":true,\"reject\":true}");
    struct ssh_action action;
    ssh_action_parse(&action, (struct ssh_slice){(const uint8_t *)json, n});
    CHECK(action.accept && action.reject);

    n = with_long_key("{\"rules\":[{\"principals\":[{\"any\":true}],\"sshUsers\":{\"*\":\"root\"},"
                      "\"action\":{\"accept\":true},",
                      ",\"ruleExpires\":\"2001-01-01T00:00:00Z\"}]}");
    CHECK(eval_at("2000-01-01T00:00:00Z", n) == SSH_POLICY_MATCH);
    CHECK(eval_at("2026-01-01T00:00:00Z", n) == SSH_POLICY_REJECT);
    return 0;
}
