/* Taildrive edits preserve sorted share preferences and leave failed edits alone. */
#include "../support/check.h"
#include "prefs/ipn_prefs.h"
#include "prefs/ipn_prefs_drive.h"
#include <string.h>

static void test_edit(void)
{
    struct ipn_prefs p = {0};
    struct ipn_drive_edit edit = {.name = " Z \xc2\xa0", .path = "/one", .who = "alice"};
    CHECK(!strcmp(ipn_prefs_drive_shares(&p), "null"));
    CHECK(ipn_prefs_drive_edit(&p, &p, &edit) == IPN_DRIVE_OK);
    edit.name = "A(_2)";
    edit.path = "/two";
    CHECK(ipn_prefs_drive_edit(&p, &p, &edit) == IPN_DRIVE_OK);
    const char *shares = "[{\"name\":\"a(_2)\",\"path\":\"/two\",\"who\":\"alice\"},"
                         "{\"name\":\"z\",\"path\":\"/one\",\"who\":\"alice\"}]";
    CHECK_STR(ipn_prefs_drive_shares(&p), shares);
    edit = (struct ipn_drive_edit){.name = "a(_2)", .new_name = " Z "};
    CHECK(ipn_prefs_drive_edit(&p, &p, &edit) == IPN_DRIVE_NAME_USED);
    edit.new_name = "oops!";
    CHECK(ipn_prefs_drive_edit(&p, &p, &edit) == IPN_DRIVE_INVALID_NAME);
    edit.name = "A(_2)";
    edit.new_name = "b";
    CHECK(ipn_prefs_drive_edit(&p, &p, &edit) == IPN_DRIVE_NOT_FOUND);
    CHECK_STR(ipn_prefs_drive_shares(&p), shares);
    edit.name = "a(_2)";
    CHECK(ipn_prefs_drive_edit(&p, &p, &edit) == IPN_DRIVE_OK);
    edit = (struct ipn_drive_edit){.name = " Z "};
    CHECK(ipn_prefs_drive_edit(&p, &p, &edit) == IPN_DRIVE_OK);
    CHECK(!strcmp(ipn_prefs_drive_shares(&p),
                  "[{\"name\":\"b\",\"path\":\"/two\",\"who\":\"alice\"}]"));
    edit.name = "b";
    CHECK(ipn_prefs_drive_edit(&p, &p, &edit) == IPN_DRIVE_OK);
    CHECK(!strcmp(ipn_prefs_drive_shares(&p), "null"));
}

int main(void)
{
    test_edit();
    return 0;
}
