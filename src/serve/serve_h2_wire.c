/* Bound libnghttp2 input and flush its borrowed output to either end of Serve. */
#include "serve/serve_h2_alloc.h"
#include "serve/serve_h2_internal.h"
#include "serve/serve_http_internal.h"
#include "serve/serve_internal.h"
#include "serve/serve_tls.h"
#include <errno.h>
#include <nghttp2/nghttp2.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

int serve_h2_wire_init(struct serve_h2_wire *io, const struct serve_h2_callbacks *callbacks,
                       void *user, int server)
{
    nghttp2_session_callbacks *cb = NULL;
    nghttp2_option *opt = NULL;
    int result = -1;
    if (!nghttp2_session_callbacks_new(&cb) && !nghttp2_option_new(&opt)) {
        nghttp2_option_set_no_auto_window_update(opt, 1);
        nghttp2_option_set_max_send_header_block_length(opt, SERVE_HEAD_MAX);
        nghttp2_option_set_max_outbound_ack(opt, SERVE_H2_ACKS);
        nghttp2_session_callbacks_set_on_begin_headers_callback(cb, callbacks->begin_headers);
        nghttp2_session_callbacks_set_on_header_callback2(cb, callbacks->header);
        nghttp2_session_callbacks_set_on_frame_recv_callback(cb, callbacks->frame_received);
        nghttp2_session_callbacks_set_on_frame_send_callback(cb, callbacks->frame_sent);
        nghttp2_session_callbacks_set_on_frame_not_send_callback(cb, callbacks->frame_unsent);
        nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cb, callbacks->data_received);
        nghttp2_session_callbacks_set_on_stream_close_callback(cb, callbacks->stream_closed);
        nghttp2_mem mem = serve_h2_memory(io->arena);
        result = server ? nghttp2_session_server_new3(&io->wire, cb, user, opt, &mem)
                        : nghttp2_session_client_new3(&io->wire, cb, user, opt, &mem);
    }
    nghttp2_session_callbacks_del(cb);
    nghttp2_option_del(opt);
    return result;
}

int serve_h2_wire_settings(struct serve_h2_wire *io, uint32_t streams)
{
    const nghttp2_settings_entry settings[] = {
        {streams ? NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS : NGHTTP2_SETTINGS_ENABLE_PUSH, streams},
        {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, SERVE_H2_WINDOW},
        {NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE, SERVE_HEAD_MAX},
    };
    return nghttp2_submit_settings(io->wire, 0, settings, sizeof settings / sizeof *settings);
}

ssize_t serve_h2_receive(struct serve_h2_wire *io, const uint8_t *data, size_t len)
{
    struct serve_h2_frames checked = io->frames;
    size_t allowed = serve_h2_frames_check(&checked, data, len);
    serve_h2_arena_limit(io->arena, SERVE_H2_DECODE_MAX);
    ssize_t used = nghttp2_session_mem_recv(io->wire, data, allowed);
    serve_h2_arena_limit(io->arena, SIZE_MAX);
    /* A DATA callback may pause to lend these bytes to the downstream stream. */
    if (used >= 0 && (size_t)used < allowed)
        serve_h2_frames_check(&io->frames, data, (size_t)used);
    else
        io->frames = checked;
    return used;
}

enum serve_step serve_h2_send(struct serve_h2_wire *io, struct serve_stream *s,
                              enum serve_side side)
{
    if (!io->output_len) {
        ssize_t n = nghttp2_session_mem_send(io->wire, &io->output);
        if (n <= 0)
            return n ? SERVE_STEP_FAILED : SERVE_STEP_WAIT;
        io->output_len = (size_t)n;
    }
    ssize_t n = serve_write(s, side, io->output, io->output_len);
    if (n <= 0)
        return n < 0 && errno == EAGAIN ? SERVE_STEP_WAIT : SERVE_STEP_FAILED;
    io->output += n;
    io->output_len -= (size_t)n;
    return SERVE_STEP_DONE;
}
