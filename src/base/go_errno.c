/* Linux file and socket errors, with the text used by Go's syscall.Errno.
 * The values and messages come from Go's syscall/zerrors_linux_*.go.
 * Copyright 2010 The Go Authors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/go_errno.h"
#include "base/fmt.h"
#include <errno.h>
#ifdef __GLIBC__
#include <asm-generic/errno-base.h>
#include <asm-generic/errno.h>
#endif
#include <stddef.h>
#include <stdint.h>

#if defined(__mips__)
#define GO_ERRNO_ARCH(X) \
    X(EDEADLOCK, "file locking deadlock error") \
    X(141, "unknown error 141") \
    X(142, "unknown error 142") \
    X(EHWPOISON, "memory page has hardware error")
#elif defined(__aarch64__)
#define GO_ERRNO_ARCH(X) X(EHWPOISON, "memory page has hardware error")
#else
#define GO_ERRNO_ARCH(X)
#endif

#define GO_ERRNO_MESSAGES(X) \
    X(EPERM, "operation not permitted") \
    X(ENOENT, "no such file or directory") \
    X(ESRCH, "no such process") \
    X(EINTR, "interrupted system call") \
    X(EIO, "input/output error") \
    X(ENXIO, "no such device or address") \
    X(E2BIG, "argument list too long") \
    X(ENOEXEC, "exec format error") \
    X(EBADF, "bad file descriptor") \
    X(ECHILD, "no child processes") \
    X(EAGAIN, "resource temporarily unavailable") \
    X(ENOMEM, "cannot allocate memory") \
    X(EACCES, "permission denied") \
    X(EFAULT, "bad address") \
    X(ENOTBLK, "block device required") \
    X(EBUSY, "device or resource busy") \
    X(EEXIST, "file exists") \
    X(EXDEV, "invalid cross-device link") \
    X(ENODEV, "no such device") \
    X(ENOTDIR, "not a directory") \
    X(EISDIR, "is a directory") \
    X(EINVAL, "invalid argument") \
    X(ENFILE, "too many open files in system") \
    X(EMFILE, "too many open files") \
    X(ENOTTY, "inappropriate ioctl for device") \
    X(ETXTBSY, "text file busy") \
    X(EFBIG, "file too large") \
    X(ENOSPC, "no space left on device") \
    X(ESPIPE, "illegal seek") \
    X(EROFS, "read-only file system") \
    X(EMLINK, "too many links") \
    X(EPIPE, "broken pipe") \
    X(EDOM, "numerical argument out of domain") \
    X(ERANGE, "numerical result out of range") \
    X(EDEADLK, "resource deadlock avoided") \
    X(ENAMETOOLONG, "file name too long") \
    X(ENOLCK, "no locks available") \
    X(ENOSYS, "function not implemented") \
    X(ENOTEMPTY, "directory not empty") \
    X(ELOOP, "too many levels of symbolic links") \
    X(ENOMSG, "no message of desired type") \
    X(EIDRM, "identifier removed") \
    X(ECHRNG, "channel number out of range") \
    X(EL2NSYNC, "level 2 not synchronized") \
    X(EL3HLT, "level 3 halted") \
    X(EL3RST, "level 3 reset") \
    X(ELNRNG, "link number out of range") \
    X(EUNATCH, "protocol driver not attached") \
    X(ENOCSI, "no CSI structure available") \
    X(EL2HLT, "level 2 halted") \
    X(EBADE, "invalid exchange") \
    X(EBADR, "invalid request descriptor") \
    X(EXFULL, "exchange full") \
    X(ENOANO, "no anode") \
    X(EBADRQC, "invalid request code") \
    X(EBADSLT, "invalid slot") \
    X(EBFONT, "bad font file format") \
    X(ENOSTR, "device not a stream") \
    X(ENODATA, "no data available") \
    X(ETIME, "timer expired") \
    X(ENOSR, "out of streams resources") \
    X(ENONET, "machine is not on the network") \
    X(ENOPKG, "package not installed") \
    X(EREMOTE, "object is remote") \
    X(ENOLINK, "link has been severed") \
    X(EADV, "advertise error") \
    X(ESRMNT, "srmount error") \
    X(ECOMM, "communication error on send") \
    X(EPROTO, "protocol error") \
    X(EMULTIHOP, "multihop attempted") \
    X(EDOTDOT, "RFS specific error") \
    X(EBADMSG, "bad message") \
    X(EOVERFLOW, "value too large for defined data type") \
    X(ENOTUNIQ, "name not unique on network") \
    X(EBADFD, "file descriptor in bad state") \
    X(EREMCHG, "remote address changed") \
    X(ELIBACC, "can not access a needed shared library") \
    X(ELIBBAD, "accessing a corrupted shared library") \
    X(ELIBSCN, ".lib section in a.out corrupted") \
    X(ELIBMAX, "attempting to link in too many shared libraries") \
    X(ELIBEXEC, "cannot exec a shared library directly") \
    X(EILSEQ, "invalid or incomplete multibyte or wide character") \
    X(ERESTART, "interrupted system call should be restarted") \
    X(ESTRPIPE, "streams pipe error") \
    X(EUSERS, "too many users") \
    X(ENOTSOCK, "socket operation on non-socket") \
    X(EDESTADDRREQ, "destination address required") \
    X(EMSGSIZE, "message too long") \
    X(EPROTOTYPE, "protocol wrong type for socket") \
    X(ENOPROTOOPT, "protocol not available") \
    X(EPROTONOSUPPORT, "protocol not supported") \
    X(ESOCKTNOSUPPORT, "socket type not supported") \
    X(EOPNOTSUPP, "operation not supported") \
    X(EPFNOSUPPORT, "protocol family not supported") \
    X(EAFNOSUPPORT, "address family not supported by protocol") \
    X(EADDRINUSE, "address already in use") \
    X(EADDRNOTAVAIL, "cannot assign requested address") \
    X(ENETDOWN, "network is down") \
    X(ENETUNREACH, "network is unreachable") \
    X(ENETRESET, "network dropped connection on reset") \
    X(ECONNABORTED, "software caused connection abort") \
    X(ECONNRESET, "connection reset by peer") \
    X(ENOBUFS, "no buffer space available") \
    X(EISCONN, "transport endpoint is already connected") \
    X(ENOTCONN, "transport endpoint is not connected") \
    X(ESHUTDOWN, "cannot send after transport endpoint shutdown") \
    X(ETOOMANYREFS, "too many references: cannot splice") \
    X(ETIMEDOUT, "connection timed out") \
    X(ECONNREFUSED, "connection refused") \
    X(EHOSTDOWN, "host is down") \
    X(EHOSTUNREACH, "no route to host") \
    X(EALREADY, "operation already in progress") \
    X(EINPROGRESS, "operation now in progress") \
    X(ESTALE, "stale file handle") \
    X(EUCLEAN, "structure needs cleaning") \
    X(ENOTNAM, "not a XENIX named type file") \
    X(ENAVAIL, "no XENIX semaphores available") \
    X(EISNAM, "is a named type file") \
    X(EREMOTEIO, "remote I/O error") \
    X(EDQUOT, "disk quota exceeded") \
    X(ENOMEDIUM, "no medium found") \
    X(EMEDIUMTYPE, "wrong medium type") \
    X(ECANCELED, "operation canceled") \
    X(ENOKEY, "required key not available") \
    X(EKEYEXPIRED, "key has expired") \
    X(EKEYREVOKED, "key has been revoked") \
    X(EKEYREJECTED, "key was rejected by service") \
    X(EOWNERDEAD, "owner died") \
    X(ENOTRECOVERABLE, "state not recoverable") \
    X(ERFKILL, "operation not possible due to RF-kill") \
    GO_ERRNO_ARCH(X)

/* Keep the message bytes contiguous to avoid a pointer relocation per entry. */
#define ERROR_FIELDS(code, msg) {(code), sizeof(msg)},
static const struct {
    saved_errno code;
    uint8_t size;
} errors[] = {GO_ERRNO_MESSAGES(ERROR_FIELDS)};
#undef ERROR_FIELDS

#define ERROR_TEXT(code, msg) msg "\0"
static const char messages[] = GO_ERRNO_MESSAGES(ERROR_TEXT);
#undef ERROR_TEXT
#undef GO_ERRNO_MESSAGES
#undef GO_ERRNO_ARCH

const char *go_errno_text(int e)
{
    const char *message = messages;
    for (size_t i = 0; i < sizeof errors / sizeof *errors; i++) {
        if (errors[i].code == e)
            return message;
        message += errors[i].size;
    }
    static char other[24];
    fmt(other, sizeof other, "errno %d", e);
    return other;
}
