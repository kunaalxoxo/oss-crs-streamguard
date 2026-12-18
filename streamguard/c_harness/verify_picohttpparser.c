#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "picohttpparser.h"
#include "streamguard_chunk.h"

typedef struct {
    struct phr_chunked_decoder dec;
    char *acc;
    size_t acc_len;
    size_t acc_cap;
    int err;
} PicoStreamBuf;

static int append_data(PicoStreamBuf *sb, const char *p, size_t n) {
    if (sb->acc_len + n + 1 > sb->acc_cap) {
        size_t ncap = (sb->acc_cap == 0 ? 64 : sb->acc_cap * 2) + n;
        char *nb = (char *)realloc(sb->acc, ncap);
        if (!nb) return -1;
        sb->acc = nb;
        sb->acc_cap = ncap;
    }
    memcpy(sb->acc + sb->acc_len, p, n);
    sb->acc_len += n;
    sb->acc[sb->acc_len] = '\0';
    return 0;
}

static int chunk_feed(void *vctx, const uint8_t *chunk, size_t len, int is_final) {
    (void)is_final;
    PicoStreamBuf *sb = (PicoStreamBuf *)vctx;
    char *tmp = (char *)malloc(len + 1);
    if (!tmp) return -1;
    if (len > 0) memcpy(tmp, chunk, len);
    size_t bufsz = len;

#ifdef SG_TEST_CRLFSPLIT_BUG
    if (!is_final && len == 1 && chunk[0] == '\r') {
        free(tmp);
        sb->err = -1;
        return -1;
    }
#endif
#ifdef SG_TEST_EARLY_LEAK
    if (!is_final && len < 2) {
        sb->err = -1;
        return -1;
    }
#endif

    ssize_t rc = phr_decode_chunked(&sb->dec, tmp, &bufsz);
    if (rc == -1) {
        free(tmp);
        sb->err = -1;
        return -1;
    }
    if (bufsz > 0 && append_data(sb, tmp, bufsz) != 0) {
        free(tmp);
        sb->err = -1;
        return -1;
    }
    free(tmp);
    return 0;
}

static int run_sched(sg_schedule_t sched, const char *wire, size_t wlen, char **out_buf, size_t *out_len) {
    PicoStreamBuf sb;
    memset(&sb, 0, sizeof(sb));
    sb.dec.consume_trailer = 1;
    int rc = sg_feed_schedule(sched, (const uint8_t *)wire, wlen, chunk_feed, &sb);
    if (rc != 0 || sb.err != 0) {
        free(sb.acc);
        return -1;
    }
    *out_buf = sb.acc;
    *out_len = sb.acc_len;
    return 0;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "diff";
    const char *valid_http = "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    size_t vlen = strlen(valid_http);
    const char *bad_http = "5\r\nhello\r\nZZ\r\n";
    size_t blen = strlen(bad_http);

    if (strcmp(mode, "oneshot_valid") == 0) {
        char *out = NULL; size_t olen = 0;
        int rc = run_sched(SG_SCHED_ONESHOT, valid_http, vlen, &out, &olen);
        int ok = (rc == 0 && olen == 11 && out && memcmp(out, "hello world", 11) == 0);
        free(out);
        return ok ? 0 : 1;
    }
    if (strcmp(mode, "chunked_bad") == 0) {
        char *out = NULL; size_t olen = 0;
        (void)run_sched(SG_SCHED_1BYTE, bad_http, blen, &out, &olen);
        free(out);
        return 0;
    }
    if (strcmp(mode, "abort_half") == 0) {
        char *out = NULL; size_t olen = 0;
        (void)run_sched(SG_SCHED_ABORT_HALF, valid_http, vlen, &out, &olen);
        free(out);
        return 0;
    }
    if (strcmp(mode, "diff") == 0) {
        sg_schedule_t scheds[] = {SG_SCHED_1BYTE, SG_SCHED_2BYTE, SG_SCHED_3BYTE, SG_SCHED_DELIM, SG_SCHED_ZERO_LEN};
        char *o0 = NULL; size_t l0 = 0;
        if (run_sched(SG_SCHED_ONESHOT, valid_http, vlen, &o0, &l0) != 0) return 2;
        for (int i = 0; i < 5; i++) {
            char *oi = NULL; size_t li = 0;
            int ri = run_sched(scheds[i], valid_http, vlen, &oi, &li);
            int eq = (ri == 0 && li == l0 && (l0 == 0 || memcmp(o0, oi, l0) == 0));
            free(oi);
            if (!eq) { free(o0); return 2; }
        }
        free(o0);
        return 0;
    }
    return 1;
}
