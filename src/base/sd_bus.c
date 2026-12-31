/* Resolve the sd-bus ABI once, without linking libsystemd into the daemon. */
#include "base/sd_bus.h"
#include <dlfcn.h>
#include <string.h>

const struct sd_bus_api *sd_bus_load(void)
{
    static struct sd_bus_api api;
    static int tried;
    if (tried)
        return api.open_system ? &api : NULL;
    tried = 1;
    void *lib = dlopen("libsystemd.so.0", RTLD_NOW | RTLD_LOCAL);
    if (!lib)
        return NULL;
    /* POSIX dlsym supports function pointers. Copy the representation without a cast. */
#define LOAD(name) \
    do { \
        void *symbol = dlsym(lib, "sd_bus_" #name); \
        if (!symbol) \
            goto missing; \
        _Static_assert(sizeof api.name == sizeof symbol, "dlsym pointer size"); \
        memcpy(&api.name, &symbol, sizeof symbol); \
    } while (0)
    LOAD(unref);
    LOAD(get_fd);
    LOAD(get_events);
    LOAD(get_timeout);
    LOAD(process);
    LOAD(set_method_call_timeout);
    LOAD(add_match_async);
    LOAD(message_new_method_call);
    LOAD(message_unref);
    LOAD(message_open_container);
    LOAD(message_close_container);
    LOAD(message_append);
    LOAD(message_append_array);
    LOAD(message_read);
    LOAD(message_get_error);
    LOAD(call);
    LOAD(error_free);
    LOAD(open_system);
#undef LOAD
    return &api;

missing:
    dlclose(lib);
    return NULL;
}
