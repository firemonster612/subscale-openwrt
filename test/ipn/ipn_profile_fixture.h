/* A logged-in profile for ipn units: a state file holding one profile whose Persist has a node
 * key and a tailnet lock key, loaded by ipn_init as the current profile, as at a restart. */
#ifndef SUBSCALE_TEST_IPN_PROFILE_FIXTURE_H
#define SUBSCALE_TEST_IPN_PROFILE_FIXTURE_H
#include "../support/check.h"
#include "ipn/ipn.h"
#include "prefs/ipn_prefs.h"
#include <stdint.h>
#include <unistd.h>

/* Replaces the state file at path. node is the private node key and nl the tailnet lock key
 * (seed, then public half); NULL leaves either out. */
static inline void ipn_profile_fixture_write(const char *path, const uint8_t node[32],
                                             const uint8_t nl[64])
{
    struct ipn_prefs p;
    char key[IPN_PROFILE_KEY_MAX] = "";
    (void)unlink(path);
    CHECK(!ipn_store_open(path));
    ipn_prefs_default(&p, IPN_ROUTES_INPUT);
    p.logged_out = 0;
    p.persist.present = 1;
    if (node)
        memcpy(p.persist.private_node_key.key.b, node, 32);
    if (nl) {
        memcpy(p.persist.network_lock_key.bytes, nl, 64);
        p.persist.network_lock_key.present = 1;
    }
    ipn_profile_create(key, &p, NULL);
    CHECK(*key && !ipn_init(path, 0, NULL));
}
#endif
