/* Taildrive grants and WebDAV path mapping used by the sharer's PeerAPI. */
#ifndef SUBSCALE_PEERAPI_DRIVE_POLICY_H
#define SUBSCALE_PEERAPI_DRIVE_POLICY_H
#include <stddef.h>

#define PEERAPI_DRIVE_PREFIX "/v0/drive"

enum drive_permission {
    DRIVE_PERMISSION_INVALID = -1,
    DRIVE_PERMISSION_NONE,
    DRIVE_PERMISSION_READ,
    DRIVE_PERMISSION_WRITE,
};

enum drive_permission peerapi_drive_permission(const char *grants, size_t len, const char *share);
int peerapi_drive_write_method(const char *method);
/* Decode a PeerAPI path, clean components and return the share and its relative path. */
int peerapi_drive_path(char *out, size_t cap, const char *raw);
/* Format a decoded URL path in the form used by Go's net/url. */
int peerapi_drive_escape(char *out, size_t cap, const char *path, int path_mode);
int peerapi_drive_clean(char *out, size_t cap, const char *raw);
/* Decode the Destination path and, when host is supplied, require the same authority. */
unsigned peerapi_drive_destination_path(char *out, size_t cap, const char *raw, const char *host);
/* Skip parent components, then check that the destination names the same child. */
unsigned peerapi_drive_destination(char *out, size_t cap, const char *raw, const char *child,
                                   unsigned skip);
/* Rewrite a leading resource tag, leaving untagged lock lists alone. */
int peerapi_drive_if(char *out, size_t cap, const char *value, const char *relative);
#endif
