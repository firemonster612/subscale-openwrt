/* Go's syscall.Errno text for Linux errors, which the reference prints where musl's
 * strerror wording differs, and storage for a stream's saved errno. */
#ifndef SUBSCALE_GO_ERRNO_H
#define SUBSCALE_GO_ERRNO_H
#include <errno.h>
#include <stdint.h>

/* The message for e, or "errno <n>" for a value Go's table lacks. Borrowed until the next
 * unknown value. */
const char *go_errno_text(int e);

/* Linux MIPS uses EDQUOT=1133. */
#if EDQUOT > UINT8_MAX
typedef uint16_t saved_errno;
#else
typedef uint8_t saved_errno;
_Static_assert(EHWPOISON <= UINT8_MAX, "Linux errno fits in one byte");
#endif
static inline saved_errno errno_save(int error)
{
    return (saved_errno)error;
}
#endif
