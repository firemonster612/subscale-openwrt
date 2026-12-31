/* client/local EditPrefs: the MaskedPrefs PATCH that up, set and down send. */
#ifndef SUBSCALE_CLI_PREFS_EDIT_H
#define SUBSCALE_CLI_PREFS_EDIT_H
#include <stdint.h>
struct ipn_prefs;
struct json_w;
/* Serialize the MaskedPrefs body: the fields mask selects, with their Set keys. */
int cli_prefs_edit_body(struct json_w *w, const struct ipn_prefs *p, const uint8_t *mask);
/* PATCH prefs with the fields mask selects. */
int cli_prefs_edit(const struct ipn_prefs *p, const uint8_t *mask);
/* EditPrefs of WantRunning alone: true as a bare up sends it, false as down does. */
int cli_prefs_edit_running(void);
int cli_prefs_edit_stopped(void);
#endif
