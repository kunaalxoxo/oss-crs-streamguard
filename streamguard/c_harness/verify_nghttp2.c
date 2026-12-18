#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <nghttp2/nghttp2.h>
#include "streamguard_chunk.h"

typedef struct {
    nghttp2_session *session;
    int frame_count;
    int data_bytes;
    int err;
    uint64_t digest;
} Nghttp2VerifyCtx;

static uint64_t fnv1a_step(uint64_t h, const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    for (size_t i = 0; i < n; i++) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static int on_frame_recv(nghttp2_session *s, const nghttp2_frame *frame, void *ud) {
    (void)s;
    Nghttp2VerifyCtx *c = (Nghttp2VerifyCtx *)ud;
    c->frame_count++;
    c->digest = fnv1a_step(c->digest, &frame->hd.type, sizeof(frame->hd.type));
    c->digest = fnv1a_step(c->digest, &frame->hd.flags, sizeof(frame->hd.flags));
    c->digest = fnv1a_step(c->digest, &frame->hd.stream_id, sizeof(frame->hd.stream_id));
    c->digest = fnv1a_step(c->digest, &frame->hd.length, sizeof(frame->hd.length));
    return 0;
}

static int on_data_chunk(nghttp2_session *s, uint8_t flags, int32_t stream_id, const uint8_t *data, size_t len, void *ud) {
    (void)s; (void)flags; (void)stream_id;
    Nghttp2VerifyCtx *c = (Nghttp2VerifyCtx *)ud;
    c->data_bytes += (int)len;
    if (len > 0) c->digest = fnv1a_step(c->digest, data, len);
    return 0;
}

static void drain_send(nghttp2_session *session) {
    for (;;) {
        const uint8_t *out = NULL;
        ssize_t n = nghttp2_session_mem_send(session, &out);
        if (n <= 0) return;
    }
}

static int feed_cb(void *vctx, const uint8_t *chunk, size_t len, int is_final) {
    (void)is_final;
    Nghttp2VerifyCtx *c = (Nghttp2VerifyCtx *)vctx;
    if (len == 0) return 0;
    ssize_t rv = nghttp2_session_mem_recv(c->session, chunk, len);
    drain_send(c->session);
    if (rv < 0) {
        c->err = (int)rv;
        return 1;
    }
    return 0;
}

static nghttp2_session *make_server_session(Nghttp2VerifyCtx *ctx) {
    nghttp2_session *session = NULL;
    nghttp2_session_callbacks *cbs = NULL;
    nghttp2_session_callbacks_new(&cbs);
    nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, on_frame_recv);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs, on_data_chunk);
    nghttp2_session_server_new(&session, cbs, ctx);
    nghttp2_session_callbacks_del(cbs);
    nghttp2_settings_entry iv = {NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, 16};
    nghttp2_submit_settings(session, NGHTTP2_FLAG_NONE, &iv, 1);
    drain_send(session);
    return session;
}

static int reset_cb(void *vctx) {
    Nghttp2VerifyCtx *c = (Nghttp2VerifyCtx *)vctx;
    nghttp2_session_del(c->session);
    c->session = make_server_session(c);
    c->frame_count = 0;
    c->data_bytes = 0;
    c->err = 0;
    c->digest = 14695981039346656037ULL;
    return c->session ? 0 : 1;
}

static int run_h2_sched(sg_schedule_t sched, const uint8_t *wire, size_t len, Nghttp2VerifyCtx *out) {
    memset(out, 0, sizeof(*out));
    out->digest = 14695981039346656037ULL;
    out->session = make_server_session(out);
    if (!out->session) return -1;
    int rc = sg_feed_schedule(sched, wire, len, feed_cb, out);
    nghttp2_session_del(out->session);
    out->session = NULL;
    return rc;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "diff";
    /* Valid HTTP/2 connection preface + empty SETTINGS + RFC-valid HEADERS + DATA + RST_STREAM + GOAWAY */
    static const uint8_t h2_wire[] = {
        /* PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n (24 bytes) */
        'P','R','I',' ','*',' ','H','T','T','P','/','2','.','0','\r','\n','\r','\n','S','M','\r','\n','\r','\n',
        /* SETTINGS frame (len=0, type=4, flags=0, stream=0) */
        0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
        /* HEADERS frame (stream 1, len=14, END_HEADERS=0x04, :method GET, :scheme http, :path /, :authority localhost) */
        0x00, 0x00, 0x0e, 0x01, 0x04, 0x00, 0x00, 0x00, 0x01,
        0x82, 0x86, 0x84, 0x41, 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't',
        /* DATA frame (stream 1, flags=0, payload "hi") */
        0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 'h', 'i',
        /* RST_STREAM (len=4, type=3, flags=0, stream=1, err=8 CANCEL) */
        0x00, 0x00, 0x04, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x08,
        /* GOAWAY (len=8, type=7, flags=0, stream=0) */
        0x00, 0x00, 0x08, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00
    };

    if (strcmp(mode, "abort_half") == 0) {
        Nghttp2VerifyCtx ctx;
        (void)run_h2_sched(SG_SCHED_ABORT_HALF, h2_wire, sizeof(h2_wire), &ctx);
        memset(&ctx, 0, sizeof(ctx));
        ctx.digest = 14695981039346656037ULL;
        ctx.session = make_server_session(&ctx);
        int rc = sg_run_reset_cycle(h2_wire, sizeof(h2_wire), h2_wire, sizeof(h2_wire), feed_cb, reset_cb, &ctx);
        nghttp2_session_del(ctx.session);
        if (rc != 0 || ctx.frame_count < 3 || ctx.data_bytes != 2) {
            fprintf(stderr, "ABORT_HALF_FAIL rc=%d err=%d frames=%d data=%d\n", rc, ctx.err, ctx.frame_count, ctx.data_bytes);
            return 2;
        }
        return 0;
    }

    if (strcmp(mode, "diff") == 0) {
        Nghttp2VerifyCtx one, c1, c2, c3, cz;
        int r0 = run_h2_sched(SG_SCHED_ONESHOT, h2_wire, sizeof(h2_wire), &one);
        int r1 = run_h2_sched(SG_SCHED_1BYTE, h2_wire, sizeof(h2_wire), &c1);
        int r2 = run_h2_sched(SG_SCHED_2BYTE, h2_wire, sizeof(h2_wire), &c2);
        int r3 = run_h2_sched(SG_SCHED_3BYTE, h2_wire, sizeof(h2_wire), &c3);
        int rz = run_h2_sched(SG_SCHED_ZERO_LEN, h2_wire, sizeof(h2_wire), &cz);
        Nghttp2VerifyCtx *all[] = {&c1, &c2, &c3, &cz};
        int rcs[] = {r1, r2, r3, rz};
        if (r0 != 0 || one.data_bytes != 2) {
            fprintf(stderr, "ONESHOT_FAIL r0=%d err=%d frames=%d data=%d\n", r0, one.err, one.frame_count, one.data_bytes);
            return 2;
        }
        for (int i = 0; i < 4; i++) {
            if (rcs[i] != r0 || all[i]->frame_count != one.frame_count ||
                all[i]->data_bytes != one.data_bytes || all[i]->digest != one.digest) {
                fprintf(stderr, "DIFF_MISMATCH sched=%d rc=%d frames=%d/%d data=%d/%d\n",
                        i, rcs[i], all[i]->frame_count, one.frame_count, all[i]->data_bytes, one.data_bytes);
                return 2;
            }
        }
        return 0;
    }

    return 1;
}
