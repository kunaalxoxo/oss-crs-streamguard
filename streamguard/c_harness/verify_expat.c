#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "expat.h"
#include "streamguard_chunk.h"

typedef struct {
    XML_Parser parser;
    int suspend_on_comment;
    int suspended_once;
    int reset_between_runs;
    int err;
    uint64_t digest;
    int start_count;
    int end_count;
    int char_bytes;
    int comment_count;
} ExpatVerifyCtx;

static uint64_t fnv1a_step(uint64_t h, const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    for (size_t i = 0; i < n; i++) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static void XMLCALL on_start(void *ud, const XML_Char *name, const XML_Char **atts) {
    ExpatVerifyCtx *c = (ExpatVerifyCtx *)ud;
    c->start_count++;
    c->digest = fnv1a_step(c->digest, name, strlen(name) + 1);
    for (int i = 0; atts && atts[i]; i++) {
        c->digest = fnv1a_step(c->digest, atts[i], strlen(atts[i]) + 1);
    }
}

static void XMLCALL on_end(void *ud, const XML_Char *name) {
    ExpatVerifyCtx *c = (ExpatVerifyCtx *)ud;
    c->end_count++;
    c->digest = fnv1a_step(c->digest, name, strlen(name) + 1);
}

static void XMLCALL on_char(void *ud, const XML_Char *s, int len) {
    ExpatVerifyCtx *c = (ExpatVerifyCtx *)ud;
    if (len > 0) {
        c->char_bytes += len;
        c->digest = fnv1a_step(c->digest, s, (size_t)len);
    }
}

static void XMLCALL on_comment(void *ud, const XML_Char *data) {
    ExpatVerifyCtx *c = (ExpatVerifyCtx *)ud;
    c->comment_count++;
    c->digest = fnv1a_step(c->digest, data, strlen(data) + 1);
    if (c->suspend_on_comment && !c->suspended_once) {
        c->suspended_once = 1;
        XML_StopParser(c->parser, XML_TRUE);
    }
}

static void init_expat_ctx(ExpatVerifyCtx *ctx, XML_Parser p, int suspend) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->parser = p;
    ctx->suspend_on_comment = suspend;
    ctx->digest = 14695981039346656037ULL;
    XML_SetUserData(p, ctx);
    XML_SetElementHandler(p, on_start, on_end);
    XML_SetCharacterDataHandler(p, on_char);
    XML_SetCommentHandler(p, on_comment);
}

static int feed_cb(void *vctx, const uint8_t *chunk, size_t len, int is_final) {
    ExpatVerifyCtx *c = (ExpatVerifyCtx *)vctx;
    enum XML_Status st = XML_Parse(c->parser, (const char *)chunk, (int)len, is_final);
    if (st == XML_STATUS_SUSPENDED) {
        st = XML_ResumeParser(c->parser);
    }
    if (st == XML_STATUS_ERROR) {
        c->err = (int)XML_GetErrorCode(c->parser);
        return 1;
    }
    return 0;
}

static int reset_cb(void *vctx) {
    ExpatVerifyCtx *c = (ExpatVerifyCtx *)vctx;
    XML_Parser p = c->parser;
    int suspend = c->suspend_on_comment;
    if (!XML_ParserReset(p, NULL)) {
        return 1;
    }
    init_expat_ctx(c, p, suspend);
    return 0;
}

static int read_file_bytes(const char *path, uint8_t **out_buf, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
    long sz = ftell(f);
    if (sz < 0) { fclose(f); return -1; }
    rewind(f);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return -1; }
    size_t nr = sz > 0 ? fread(buf, 1, (size_t)sz, f) : 0;
    fclose(f);
    buf[nr] = '\0';
    *out_buf = buf;
    *out_len = nr;
    return 0;
}

static int run_expat_sched(sg_schedule_t sched, const uint8_t *buf, size_t len, int suspend, ExpatVerifyCtx *out) {
    XML_Parser p = XML_ParserCreate(NULL);
    if (!p) return -1;
    init_expat_ctx(out, p, suspend);
#ifdef SG_TEST_OVERREJECT_SUSPEND
    if (suspend) {
        out->err = -2;
        XML_ParserFree(p);
        return -2;
    }
#endif
    int rc = sg_feed_schedule(sched, buf, len, feed_cb, out);
    XML_ParserFree(p);
    return rc;
}

static void make_default_entity_payload(uint8_t *buf, size_t *out_len) {
    const char *head = "<!DOCTYPE a [<!ENTITY e '<!--COMMENT-->a'>]><a>&e;<b>\n<";
    size_t hlen = strlen(head);
    memcpy(buf, head, hlen);
    memset(buf + hlen, 'a', 4000);
    memcpy(buf + hlen + 4000, "/></b></a>", 10);
    *out_len = hlen + 4000 + 10;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "diff";

    if (strcmp(mode, "pov") == 0 && argc > 2) {
        uint8_t *buf = NULL;
        size_t len = 0;
        if (read_file_bytes(argv[2], &buf, &len) != 0) return 3;
        ExpatVerifyCtx out;
        (void)run_expat_sched(SG_SCHED_ONESHOT, buf, len, 1, &out);
        free(buf);
        return 0;
    }

    if (strcmp(mode, "pov_all") == 0 && argc > 2) {
        uint8_t *buf = NULL;
        size_t len = 0;
        if (read_file_bytes(argv[2], &buf, &len) != 0) return 3;
        const sg_schedule_t scheds[] = {
            SG_SCHED_ONESHOT, SG_SCHED_1BYTE, SG_SCHED_2BYTE, SG_SCHED_3BYTE,
            SG_SCHED_DELIM, SG_SCHED_ZERO_LEN, SG_SCHED_ABORT_HALF,
        };
        ExpatVerifyCtx out;
        for (size_t i = 0; i < sizeof(scheds) / sizeof(scheds[0]); i++) {
            (void)run_expat_sched(scheds[i], buf, len, 1, &out);
        }
        XML_Parser p = XML_ParserCreate(NULL);
        if (p) {
            const char *valid = "<a><b/></a>";
            init_expat_ctx(&out, p, 1);
            (void)sg_run_reset_cycle(buf, len, (const uint8_t *)valid, strlen(valid), feed_cb, reset_cb, &out);
            XML_ParserFree(p);
        }
        free(buf);
        return 0;
    }

    if (strcmp(mode, "chunked_pov") == 0) {
        uint8_t *buf = NULL;
        size_t len = 0;
        if (argc > 2) {
            if (read_file_bytes(argv[2], &buf, &len) != 0) return 3;
        } else {
            buf = (uint8_t *)malloc(4200);
            if (!buf) return 3;
            make_default_entity_payload(buf, &len);
        }
        /* Split directly around entity+comment boundary plus delim & zero-len */
        const size_t cuts[] = {10, 54, 128, 1024};
        XML_Parser p = XML_ParserCreate(NULL);
        if (!p) { free(buf); return 3; }
        ExpatVerifyCtx ctx;
        init_expat_ctx(&ctx, p, 1);
        (void)sg_feed_boundaries(buf, len, cuts, 4, 1, feed_cb, &ctx);
        XML_ParserFree(p);

        (void)run_expat_sched(SG_SCHED_DELIM, buf, len, 1, &ctx);
        (void)run_expat_sched(SG_SCHED_ZERO_LEN, buf, len, 1, &ctx);
        free(buf);
        return 0;
    }

    if (strcmp(mode, "abort_half") == 0) {
        uint8_t *buf = (uint8_t *)malloc(4200);
        if (!buf) return 3;
        size_t len = 0;
        make_default_entity_payload(buf, &len);
        ExpatVerifyCtx ctx;
        (void)run_expat_sched(SG_SCHED_ABORT_HALF, buf, len, 1, &ctx);

        const char *valid = "<!DOCTYPE a [<!ENTITY e '<!--c-->ok'>]><a>&e;<b><c/></b></a>";
        XML_Parser p = XML_ParserCreate(NULL);
        if (!p) { free(buf); return 3; }
        init_expat_ctx(&ctx, p, 1);
        int rc = sg_run_reset_cycle(buf, len, (const uint8_t *)valid, strlen(valid), feed_cb, reset_cb, &ctx);
        XML_ParserFree(p);
        free(buf);
        return rc == 0 ? 0 : 2;
    }

    if (strcmp(mode, "normal") == 0) {
        const char *doc1 = "<root><item id=\"1\">x</item><item id=\"2\"/></root>";
        const char *doc2 = "<!DOCTYPE a [<!ENTITY e 'ok'>]><a>&e;</a>";
        const char *docs[2] = {doc1, doc2};
        for (int i = 0; i < 2; i++) {
            ExpatVerifyCtx c0, c1;
            if (run_expat_sched(SG_SCHED_ONESHOT, (const uint8_t *)docs[i], strlen(docs[i]), 0, &c0) != 0) return 2;
            if (run_expat_sched(SG_SCHED_1BYTE, (const uint8_t *)docs[i], strlen(docs[i]), 0, &c1) != 0) return 2;
            if (c0.digest != c1.digest || c0.start_count != c1.start_count || c0.end_count != c1.end_count) return 2;
        }
        return 0;
    }

    if (strcmp(mode, "diff") == 0) {
        const char *valid1 = "<!DOCTYPE a [<!ENTITY e '<!--c-->ok'>]><a>&e;<b k=\"v\"><c>hi</c></b></a>";
        const char *valid2 = "<root><item id=\"1\">x</item><item id=\"2\"/></root>";
        const char *docs[2] = {valid1, valid2};
        const int suspends[2] = {1, 0};
        for (int d = 0; d < 2; d++) {
            const char *valid = docs[d];
            size_t vlen = strlen(valid);
            ExpatVerifyCtx one, c1, c2, c3, cd, cz;
            int r0 = run_expat_sched(SG_SCHED_ONESHOT, (const uint8_t *)valid, vlen, suspends[d], &one);
            int r1 = run_expat_sched(SG_SCHED_1BYTE, (const uint8_t *)valid, vlen, suspends[d], &c1);
            int r2 = run_expat_sched(SG_SCHED_2BYTE, (const uint8_t *)valid, vlen, suspends[d], &c2);
            int r3 = run_expat_sched(SG_SCHED_3BYTE, (const uint8_t *)valid, vlen, suspends[d], &c3);
            int rd = run_expat_sched(SG_SCHED_DELIM, (const uint8_t *)valid, vlen, suspends[d], &cd);
            int rz = run_expat_sched(SG_SCHED_ZERO_LEN, (const uint8_t *)valid, vlen, suspends[d], &cz);
            ExpatVerifyCtx *all[] = {&c1, &c2, &c3, &cd, &cz};
            int rcs[] = {r1, r2, r3, rd, rz};
            if (r0 != 0) return 2;
            for (int i = 0; i < 5; i++) {
                if (rcs[i] != r0 || all[i]->digest != one.digest ||
                    all[i]->start_count != one.start_count || all[i]->end_count != one.end_count ||
                    all[i]->char_bytes != one.char_bytes || all[i]->comment_count != one.comment_count) {
                    fprintf(stderr, "DIFF_MISMATCH doc=%d sched=%d rc=%d start=%d/%d end=%d/%d\n",
                            d, i, rcs[i], all[i]->start_count, one.start_count, all[i]->end_count, one.end_count);
                    return 2;
                }
            }
        }
        /* Empty and malformed inputs should fail gracefully without sanitizer crashes */
        ExpatVerifyCtx empty_ctx, bad_ctx;
        (void)run_expat_sched(SG_SCHED_ZERO_LEN, (const uint8_t *)"", 0, 0, &empty_ctx);
        const char *bad = "<a><b>unclosed";
        (void)run_expat_sched(SG_SCHED_1BYTE, (const uint8_t *)bad, strlen(bad), 0, &bad_ctx);
        return 0;
    }

    return 1;
}
