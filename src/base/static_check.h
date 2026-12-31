/* A compile-time check that is an expression, for a table row's initializer, where a
 * _Static_assert declaration cannot go. */
#ifndef SUBSCALE_STATIC_CHECK_H
#define SUBSCALE_STATIC_CHECK_H

/* The constant 0, failing the build with msg unless cond holds. */
#define STATIC_CHECK(cond, msg) \
    (0 * sizeof(struct { \
         _Static_assert(cond, msg); \
         int unused; \
     }))
#endif
