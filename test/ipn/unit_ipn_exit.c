/* An ExitNodeIP becomes the holder's StableID once the backend's netmap has it, and
 * choosing an exit node by hand ends automatic selection. */
#include "../netmap/netmap_fixture.h"
#include "ipn/ipn_internal.h"
#include "netmap/netmap.h"
#include "prefs/ipn_prefs.h"
#include <string.h>

static struct netmap nm;
static uint8_t arena[16384];

int main(void)
{
    static const char map[] =
        "{\"Node\":{\"ID\":1,\"StableID\":\"self\",\"Addresses\":[\"100.64.0.1/32\"]},"
        "\"Peers\":[{\"ID\":2,\"StableID\":\"exit\",\"Addresses\":"
        "[\"100.64.0.2/32\",\"fd7a:115c:a1e0::2/128\"]}]}";
    netmap_fixture(&nm, arena, sizeof arena, map, strlen(map));
    static struct ipn_prefs p;
    strcpy(p.exit_node_ip, "fd7a:115c:a1e0::2");
    strcpy(p.exit_node_id, "stale");
    CHECK(ipn_exit_resolve(&p) == 1); /* before the first netmap */
    CHECK(!p.exit_node_id[0] && !strcmp(p.exit_node_ip, "fd7a:115c:a1e0::2"));
    CHECK(ipn_exit_resolve(&p) == 0);
    ipn_adopt_netmap(&nm);
    CHECK(ipn_exit_resolve(&p) == 1);
    CHECK(!strcmp(p.exit_node_id, "exit") && !p.exit_node_ip[0]);
    CHECK(ipn_exit_resolve(&p) == 0); /* nothing left to resolve */
    /* An address nobody holds yet clears the ID and waits. */
    strcpy(p.exit_node_ip, "100.64.0.9");
    CHECK(ipn_exit_resolve(&p) == 1);
    CHECK(!p.exit_node_id[0] && !strcmp(p.exit_node_ip, "100.64.0.9"));
    CHECK(ipn_exit_resolve(&p) == 0);

    static struct ipn_prefs edit;
    ipn_prefs_mask mask = {0};
    strcpy(p.auto_exit_node, "any");
    strcpy(p.internal_exit_node_prior, "exit");
    mask[IPF_EXIT_NODE_ID] = 1;
    ipn_exit_adjust_edit(&p, &edit, mask);
    CHECK(!p.auto_exit_node[0] && !p.internal_exit_node_prior[0]);
    return 0;
}
