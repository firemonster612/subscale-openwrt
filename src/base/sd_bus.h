/* The subset of libsystemd's public sd-bus ABI we load at runtime. */
#ifndef SUBSCALE_SD_BUS_H
#define SUBSCALE_SD_BUS_H
#include <stddef.h>
#include <stdint.h>

typedef struct sd_bus sd_bus;
typedef struct sd_bus_message sd_bus_message;
typedef struct sd_bus_slot sd_bus_slot;
typedef struct {
    const char *name;
    const char *message;
    int _need_free;
} sd_bus_error;
typedef int (*sd_bus_message_handler_t)(sd_bus_message *, void *, sd_bus_error *);

struct sd_bus_api {
    int (*open_system)(sd_bus **);
    sd_bus *(*unref)(sd_bus *);
    int (*get_fd)(sd_bus *);
    int (*get_events)(sd_bus *);
    int (*get_timeout)(sd_bus *, uint64_t *);
    int (*process)(sd_bus *, sd_bus_message **);
    int (*set_method_call_timeout)(sd_bus *, uint64_t);
    int (*add_match_async)(sd_bus *, sd_bus_slot **, const char *, sd_bus_message_handler_t,
                           sd_bus_message_handler_t, void *);
    int (*message_new_method_call)(sd_bus *, sd_bus_message **, const char *, const char *,
                                   const char *, const char *);
    sd_bus_message *(*message_unref)(sd_bus_message *);
    int (*message_open_container)(sd_bus_message *, char, const char *);
    int (*message_close_container)(sd_bus_message *);
    int (*message_append)(sd_bus_message *, const char *, ...);
    int (*message_append_array)(sd_bus_message *, char, const void *, size_t);
    int (*message_read)(sd_bus_message *, const char *, ...);
    const sd_bus_error *(*message_get_error)(sd_bus_message *);
    int (*call)(sd_bus *, sd_bus_message *, uint64_t, sd_bus_error *, sd_bus_message **);
    void (*error_free)(sd_bus_error *);
};

#ifndef UTS_OMIT_DBUS
const struct sd_bus_api *sd_bus_load(void);
#else
static inline const struct sd_bus_api *sd_bus_load(void)
{
    return NULL;
}
#endif
#endif
