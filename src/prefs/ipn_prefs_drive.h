/* The Linux Taildrive share list stored in Prefs. */
#ifndef SUBSCALE_IPN_PREFS_DRIVE_H
#define SUBSCALE_IPN_PREFS_DRIVE_H

struct ipn_prefs;

struct ipn_drive_edit {
    const char *name;
    const char *new_name; /* rename to this name */
    const char *path;     /* add or replace with this directory */
    const char *who;
    const char *bookmark; /* optional base64 */
};

enum ipn_drive_result {
    IPN_DRIVE_OK,
    IPN_DRIVE_INVALID_NAME,
    IPN_DRIVE_NOT_FOUND,
    IPN_DRIVE_NAME_USED,
    IPN_DRIVE_TOO_LARGE,
    IPN_DRIVE_SAVE_FAILED
};

const char *ipn_prefs_drive_shares(const struct ipn_prefs *p);
/* Upsert with path, rename with new_name, or remove. posix input strings must be NUL
 * terminated. On failure dst is unchanged. dst and src may be the same. */
enum ipn_drive_result ipn_prefs_drive_edit(struct ipn_prefs *dst, const struct ipn_prefs *src,
                                           const struct ipn_drive_edit *edit);
#endif
