/* Exercise Taildrive grant precedence and the composite WebDAV URL mapping. */
#include "../support/check.h"
#include "base/lit.h"
#include "peerapi/peerapi_drive_policy.h"
#include <string.h>

static void permissions(void)
{
    static const char grants[] = "[{\"shares\":[\"*\",\"ignored\"],\"access\":\"ro\"},"
                                 "{\"Shares\":[\"docs\"],\"Access\":\"rw\"},"
                                 "{\"shares\":[\"docs\"],\"access\":\"ro\"}]";
    CHECK(peerapi_drive_permission(grants, sizeof grants - 1, "docs") == DRIVE_PERMISSION_WRITE);
    CHECK(peerapi_drive_permission(grants, sizeof grants - 1, "other") == DRIVE_PERMISSION_READ);
    CHECK(peerapi_drive_permission(LIT("[]"), "docs") == DRIVE_PERMISSION_NONE);
    CHECK(peerapi_drive_permission(LIT("[{\"shares\":[1]}]"), "docs") == DRIVE_PERMISSION_INVALID);
    CHECK(peerapi_drive_permission(LIT("[{\"shares\":[\"docs\"]}]"), "docs") ==
          DRIVE_PERMISSION_READ);
    CHECK(peerapi_drive_write_method("LOCK"));
    CHECK(peerapi_drive_write_method("POST"));
    CHECK(!peerapi_drive_write_method("PROPFIND"));
}

static void routing(void)
{
    char path[96], value[96];
    CHECK(peerapi_drive_path(path, sizeof path, "/v0/dr%69ve/docs/a/../caf%C3%A9//file.") == 1);
    CHECK(!strcmp(path, "docs/café/file"));
    CHECK(!peerapi_drive_escape(value, sizeof value, path, 1));
    CHECK(!strcmp(value, "docs/caf%C3%A9/file"));
    CHECK(peerapi_drive_path(path, sizeof path, "/v0/drive/%00") == -1);
    CHECK(peerapi_drive_path(path, sizeof path, "/v0/put/docs") == 0);
    CHECK(peerapi_drive_path(path, sizeof path, "/") == 0);
    CHECK(!peerapi_drive_destination(value, sizeof value, "http://peer/docs/a/../b%20c?x#y", "docs",
                                     0));
    CHECK(!strcmp(value, "/b%20c"));
    CHECK(peerapi_drive_destination(value, sizeof value, "/other/file", "docs", 0) == 409);
    CHECK(!peerapi_drive_if(value, sizeof value, "<http://peer/old> (<123>)", "/b c"));
    CHECK(!strcmp(value, "</b%20c> (<123>)"));
    CHECK(!peerapi_drive_if(value, sizeof value, "(<123>)", "/b c"));
    CHECK(!strcmp(value, "(<123>)"));
}

int main(void)
{
    permissions();
    routing();
    return 0;
}
