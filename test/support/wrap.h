/* Checks an ld --wrap stub against the function it replaces, so a stub whose signature
 * differs fails to compile instead of linking. Write WRAP_STUB(name); after the
 * __wrap_name definition of a test linked with -Wl,--wrap=name. It compares the types
 * without declaring the stub again, so attributes of the real declaration (glibc marks
 * poll's array write-only) do not reach the stub. */
#ifndef SUBSCALE_TEST_WRAP_H
#define SUBSCALE_TEST_WRAP_H
#define WRAP_STUB(name) \
    _Static_assert(__builtin_types_compatible_p(__typeof__(name), __typeof__(__wrap_##name)), \
                   "__wrap_" #name " must have the type of " #name)
#endif
