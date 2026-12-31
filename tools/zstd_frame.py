"""Compress a reference CLI text frame for the project's 32 KiB decoder."""
import ctypes
import ctypes.util


def compress(data):
    lib = ctypes.CDLL(ctypes.util.find_library('zstd'))
    lib.ZSTD_createCCtx.restype = ctypes.c_void_p
    lib.ZSTD_CCtx_setParameter.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int]
    lib.ZSTD_compress2.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                                 ctypes.c_void_p, ctypes.c_size_t]
    lib.ZSTD_compress2.restype = ctypes.c_size_t
    lib.ZSTD_freeCCtx.argtypes = [ctypes.c_void_p]
    ctx = lib.ZSTD_createCCtx()
    assert ctx
    # ZSTD_c_compressionLevel and ZSTD_c_windowLog. The decoder needs 32 KiB.
    assert lib.ZSTD_CCtx_setParameter(ctx, 100, 22) == 22
    assert lib.ZSTD_CCtx_setParameter(ctx, 101, 15) == 15
    out = ctypes.create_string_buffer(len(data) + 1024)
    size = lib.ZSTD_compress2(ctx, out, len(out), data, len(data))
    lib.ZSTD_freeCCtx(ctx)
    assert size < len(out)
    return out.raw[:size]
