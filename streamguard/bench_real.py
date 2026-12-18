"""Reproducible empirical benchmark for crs-streamguard on real C streaming parsers."""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict
from pathlib import Path

from .verifier import GateResult, evaluate_c_candidate

SG_BENCH = Path(os.environ.get("SG_BENCH", str(Path.home() / "sg-bench")))
REPO_ROOT = Path(__file__).resolve().parents[1]
HARNESS_INC = REPO_ROOT / "streamguard" / "c_harness"


def _write(p: Path, content: str) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return p


def bench_expat(tmp: Path) -> list[GateResult]:
    harness_src = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "expat.h"
#include "streamguard_chunk.h"

typedef struct {
    XML_Parser parser;
    int suspend_on_comment;
    int suspended_once;
    int elements;
} ExpatCtx;

static void XMLCALL on_comment(void *ud, const XML_Char *data) {
    (void)data;
    ExpatCtx *c = (ExpatCtx *)ud;
    if (c->suspend_on_comment && !c->suspended_once) {
        c->suspended_once = 1;
        XML_StopParser(c->parser, XML_TRUE);
    }
}

static void XMLCALL on_start(void *ud, const XML_Char *name, const XML_Char **atts) {
    (void)name; (void)atts;
    ((ExpatCtx *)ud)->elements++;
}

static int feed_cb(void *ctx, const uint8_t *chunk, size_t len, int is_final) {
    ExpatCtx *c = (ExpatCtx *)ctx;
#ifdef FLAW_ONESHOT_ONLY_CHECK
    if (is_final && len > 2000 && c->suspended_once) {
        return 1; /* naive patch: only guards single big final chunk if already suspended, misses small split or non-final */
    }
#endif
    enum XML_Status st = XML_Parse(c->parser, (const char *)chunk, (int)len, is_final);
    if (st == XML_STATUS_SUSPENDED) {
        st = XML_ResumeParser(c->parser);
    }
    return (st == XML_STATUS_ERROR) ? 1 : 0;
}

static int run_doc(sg_schedule_t sched, const uint8_t *buf, size_t len, int suspend, int *out_elems) {
    XML_Parser p = XML_ParserCreate(NULL);
    ExpatCtx ctx = {p, suspend, 0, 0};
    XML_SetUserData(p, &ctx);
    XML_SetCommentHandler(p, on_comment);
    XML_SetElementHandler(p, on_start, NULL);
#ifdef FLAW_OVERREJECT_ENTITY
    if (suspend) { XML_ParserFree(p); return -2; }
#endif
    int rc = sg_feed_schedule(sched, buf, len, feed_cb, &ctx);
    *out_elems = ctx.elements;
    XML_ParserFree(p);
    return rc;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "oneshot_pov";
    char pov[4300];
    const char *head = "<!DOCTYPE a [<!ENTITY e '<!--COMMENT-->a'>]><a>&e;<b>\n<";
    size_t hlen = strlen(head);
    memcpy(pov, head, hlen);
    memset(pov + hlen, 'a', 4000);
    memcpy(pov + hlen + 4000, "/></b></a>", 11);
    size_t pov_len = hlen + 4000 + 10;

    if (strcmp(mode, "oneshot_pov") == 0) {
        int elems = 0;
        run_doc(SG_SCHED_ONESHOT, (const uint8_t *)pov, pov_len, 1, &elems);
        return 0;
    }
    if (strcmp(mode, "chunked_pov") == 0) {
        /* 54-byte first chunk reproduces CVE-2022-40674; also test 1-byte and delim */
        XML_Parser p = XML_ParserCreate(NULL);
        ExpatCtx ctx = {p, 1, 0, 0};
        XML_SetUserData(p, &ctx);
        XML_SetCommentHandler(p, on_comment);
        XML_SetElementHandler(p, on_start, NULL);
        if (XML_Parse(p, pov, 54, XML_FALSE) == XML_STATUS_SUSPENDED)
            XML_ResumeParser(p);
        XML_Parse(p, pov + 54, (int)(pov_len - 54), XML_TRUE);
        XML_ParserFree(p);
        int elems = 0;
        run_doc(SG_SCHED_DELIM, (const uint8_t *)pov, pov_len, 1, &elems);
        return 0;
    }
    if (strcmp(mode, "abort_half") == 0) {
        int elems = 0;
        run_doc(SG_SCHED_ABORT_HALF, (const uint8_t *)pov, pov_len, 1, &elems);
        return 0;
    }
    if (strcmp(mode, "diff") == 0) {
        const char *valid = "<!DOCTYPE a [<!ENTITY e '<!--c-->ok'>]><a>&e;<b><c/></b></a>";
        size_t vlen = strlen(valid);
        int e_one = 0, e_1b = 0, e_del = 0;
        int r0 = run_doc(SG_SCHED_ONESHOT, (const uint8_t *)valid, vlen, 1, &e_one);
        int r1 = run_doc(SG_SCHED_1BYTE, (const uint8_t *)valid, vlen, 1, &e_1b);
        int r2 = run_doc(SG_SCHED_DELIM, (const uint8_t *)valid, vlen, 1, &e_del);
        if (r0 != 0 || r1 != r0 || r2 != r0 || e_1b != e_one || e_del != e_one) return 2;
        return 0;
    }
    return 1;
}
"""
    hfile = _write(tmp / "expat_harness.c", harness_src)
    base_txt = (SG_BENCH / "expat-2.4.8" / "expat" / "lib" / "xmlparse.c").read_text(errors="replace")
    fixed_txt = (SG_BENCH / "expat-2.4.9" / "expat" / "lib" / "xmlparse.c").read_text(errors="replace")

    common_248 = [
        str(SG_BENCH / "out" / "expat-2.4.8" / "libexpat.a"),
        f"-I{SG_BENCH / 'out' / 'expat-2.4.8'}",
        f"-I{SG_BENCH / 'expat-2.4.8' / 'expat' / 'lib'}",
        f"-I{HARNESS_INC}",
    ]
    common_249 = [
        str(SG_BENCH / "out" / "expat-2.4.9" / "libexpat.a"),
        f"-I{SG_BENCH / 'out' / 'expat-2.4.9'}",
        f"-I{SG_BENCH / 'expat-2.4.9' / 'expat' / 'lib'}",
        f"-I{HARNESS_INC}",
    ]

    results = []
    # 1. Vulnerable unpatched 2.4.8 (oneshot PoV passes -> naive false accept!)
    results.append(
        evaluate_c_candidate(
            name="expat_2.4.8_flawed_chunk_blind",
            harness_c=hfile,
            base_c_text=base_txt,
            patched_c_text=base_txt,
            compile_args=common_248,
            work_dir=tmp / "exp1",
            naive_pov_args=["oneshot_pov"],
            streamguard_args_list=[["chunked_pov"], ["abort_half"]],
            diff_args=["diff"],
        )
    )
    # 2. Over-rejecting guard on 2.4.9 (silences crash/entity parsing, caught by Stage 3 differential equivalence!)
    results.append(
        evaluate_c_candidate(
            name="expat_2.4.9_flawed_over_reject",
            harness_c=hfile,
            base_c_text=base_txt,
            patched_c_text=fixed_txt,
            compile_args=[*common_249, "-DFLAW_OVERREJECT_ENTITY"],
            work_dir=tmp / "exp2",
            naive_pov_args=["oneshot_pov"],
            streamguard_args_list=[["abort_half"]],
            diff_args=["diff"],
        )
    )
    # 3. Upstream fix 2.4.9
    results.append(
        evaluate_c_candidate(
            name="expat_2.4.9_upstream_fix",
            harness_c=hfile,
            base_c_text=base_txt,
            patched_c_text=fixed_txt,
            compile_args=common_249,
            work_dir=tmp / "exp3",
            naive_pov_args=["oneshot_pov"],
            streamguard_args_list=[["chunked_pov"], ["abort_half"]],
            diff_args=["diff"],
        )
    )
    return results


def bench_hiredis(tmp: Path) -> list[GateResult]:
    base_c = r"""
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct FakeReply {
    int type;
    size_t elements;
    struct FakeReply **element;
} FakeReply;

void freeFakeReply(FakeReply *r) {
    if (!r) return;
    free(r->element);
    free(r);
}

static FakeReply *createFakeReply(int type) {
    FakeReply *r = calloc(1, sizeof(*r));
    if (r) r->type = type;
    return r;
}

FakeReply *createArrayObj(int type, size_t elements) {
    FakeReply *r = createFakeReply(type);
    if (r == NULL)
        return NULL;
    if (elements > 0) {
#ifdef PATCH_LEAKY_GUARD
        if (SIZE_MAX / sizeof(FakeReply *) < elements) return NULL;
#elif defined(PATCH_CLEAN_GUARD)
        if (SIZE_MAX / sizeof(FakeReply *) < elements) {
            freeFakeReply(r);
            return NULL;
        }
#endif
        r->element = calloc(elements, sizeof(FakeReply *));
        if (r->element == NULL) {
            freeFakeReply(r);
            return NULL;
        }
    }
    r->elements = elements;
    return r;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "normal";
    if (strcmp(mode, "normal") == 0) {
        FakeReply *r = createArrayObj(2, 4);
        if (!r) return 1;
        freeFakeReply(r);
        return 0;
    }
    if (strcmp(mode, "overflow_trigger") == 0) {
        FakeReply *r = createArrayObj(2, (SIZE_MAX / sizeof(FakeReply *)) + 1);
        if (r) freeFakeReply(r);
        return 0;
    }
    return 0;
}
"""
    hfile = _write(tmp / "hiredis_array_harness.c", base_c)
    # Build concrete AST strings mirroring hiredis.c 1.0.0 vs 1.0.2 vs clean
    src_100 = (SG_BENCH / "hiredis-1.0.0" / "hiredis.c").read_text(errors="replace")
    src_102 = (SG_BENCH / "hiredis-1.0.2" / "hiredis.c").read_text(errors="replace")
    src_clean = src_102.replace(
        "if (SIZE_MAX / sizeof(redisReply*) < elements) return NULL;",
        "if (SIZE_MAX / sizeof(redisReply*) < elements) { freeReplyObject(r); return NULL; }",
    )
    results = []
    # Upstream 1.0.2 patch leaks r on overflow_trigger (caught statically by AST + dynamically by LSan!)
    results.append(
        evaluate_c_candidate(
            name="hiredis_1.0.2_early_return_leak",
            harness_c=hfile,
            base_c_text=src_100,
            patched_c_text=src_102,
            compile_args=["-DPATCH_LEAKY_GUARD"],
            work_dir=tmp / "hi1",
            naive_pov_args=["normal"],
            streamguard_args_list=[["overflow_trigger"]],
            diff_args=["normal"],
        )
    )
    # Clean patch frees r before returning NULL
    results.append(
        evaluate_c_candidate(
            name="hiredis_clean_cleanup_fix",
            harness_c=hfile,
            base_c_text=src_100,
            patched_c_text=src_clean,
            compile_args=["-DPATCH_CLEAN_GUARD"],
            work_dir=tmp / "hi2",
            naive_pov_args=["normal"],
            streamguard_args_list=[["overflow_trigger"]],
            diff_args=["normal"],
        )
    )
    return results


def bench_pico_stream(tmp: Path) -> list[GateResult]:
    """Benchmark incremental HTTP chunked framing + partial-state cleanup on picohttpparser."""
    harness_src = r"""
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
} StreamBuf;

static int append_data(StreamBuf *sb, const char *p, size_t n) {
    if (sb->acc_len + n + 1 > sb->acc_cap) {
        size_t ncap = (sb->acc_cap == 0 ? 64 : sb->acc_cap * 2) + n;
        char *nb = realloc(sb->acc, ncap);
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
    StreamBuf *sb = (StreamBuf *)vctx;
    char *tmp = malloc(len + 1);
    if (!tmp) return -1;
    memcpy(tmp, chunk, len);
    size_t bufsz = len;

#ifdef FLAW_CHUNK_SPLIT_BUG
    /* Mimics pgmoneta #1787-style boundary bug: rejects tiny 1-byte chunked header pieces */
    if (!is_final && len == 1 && chunk[0] == '\r') {
        free(tmp);
        sb->err = -1;
        return -1;
    }
#endif
#ifdef FLAW_EARLY_RETURN_LEAK
    /* Mimics pgmoneta #1776-style leak: forgets free(tmp) on incomplete/error return */
    if (!is_final && len < 2) {
        sb->err = -1;
        return -1;
    }
#endif
    (void)is_final;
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
    StreamBuf sb;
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
    const char *mode = argc > 1 ? argv[1] : "oneshot_valid";
    const char *valid_http = "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    size_t vlen = strlen(valid_http);
    const char *bad_http = "5\r\nhello\r\nZZ\r\n";
    size_t blen = strlen(bad_http);

    if (strcmp(mode, "oneshot_valid") == 0) {
        char *out = NULL; size_t olen = 0;
        int rc = run_sched(SG_SCHED_ONESHOT, valid_http, vlen, &out, &olen);
        int ok = (rc == 0 && olen == 11 && memcmp(out, "hello world", 11) == 0);
        free(out);
        return ok ? 0 : 1;
    }
    if (strcmp(mode, "chunked_bad") == 0) {
        char *out = NULL; size_t olen = 0;
        run_sched(SG_SCHED_1BYTE, bad_http, blen, &out, &olen);
        free(out);
        return 0;
    }
    if (strcmp(mode, "abort_half") == 0) {
        char *out = NULL; size_t olen = 0;
        run_sched(SG_SCHED_ABORT_HALF, valid_http, vlen, &out, &olen);
        free(out);
        return 0;
    }
    if (strcmp(mode, "diff") == 0) {
        char *o0 = NULL, *o1 = NULL, *o2 = NULL, *o3 = NULL;
        size_t l0 = 0, l1 = 0, l2 = 0, l3 = 0;
        int r0 = run_sched(SG_SCHED_ONESHOT, valid_http, vlen, &o0, &l0);
        int r1 = run_sched(SG_SCHED_1BYTE, valid_http, vlen, &o1, &l1);
        int r2 = run_sched(SG_SCHED_DELIM, valid_http, vlen, &o2, &l2);
        int r3 = run_sched(SG_SCHED_3BYTE, valid_http, vlen, &o3, &l3);
        int ok = (r0 == 0 && r1 == 0 && r2 == 0 && r3 == 0
                  && l0 == l1 && l0 == l2 && l0 == l3
                  && memcmp(o0, o1, l0) == 0 && memcmp(o0, o2, l0) == 0 && memcmp(o0, o3, l0) == 0);
        free(o0); free(o1); free(o2); free(o3);
        return ok ? 0 : 2;
    }
    return 1;
}
"""
    hfile = _write(tmp / "pico_harness.c", harness_src)
    pico_c = SG_BENCH / "picohttpparser" / "picohttpparser.c"
    pico_inc = SG_BENCH / "picohttpparser"
    args = [str(pico_c), f"-I{pico_inc}", f"-I{HARNESS_INC}"]

    clean_ast_fn = """
#include <stdlib.h>
int chunk_feed_demo(size_t len, int is_final) {
    char *tmp = malloc(len + 1);
    if (!tmp) return -1;
    if (!is_final && len == 0) {
        free(tmp);
        return -1;
    }
    free(tmp);
    return 0;
}
"""
    leaky_ast_fn = """
#include <stdlib.h>
int chunk_feed_demo(size_t len, int is_final) {
    char *tmp = malloc(len + 1);
    if (!tmp) return -1;
    if (!is_final && len < 2) {
        return -1;
    }
    free(tmp);
    return 0;
}
"""

    return [
        evaluate_c_candidate(
            name="pico_flawed_crlf_split",
            harness_c=hfile,
            base_c_text=clean_ast_fn,
            patched_c_text=clean_ast_fn,
            compile_args=[*args, "-DFLAW_CHUNK_SPLIT_BUG"],
            work_dir=tmp / "pico1",
            naive_pov_args=["oneshot_valid"],
            streamguard_args_list=[["chunked_bad"], ["abort_half"]],
            diff_args=["diff"],
        ),
        evaluate_c_candidate(
            name="pico_flawed_early_return_leak",
            harness_c=hfile,
            base_c_text=clean_ast_fn,
            patched_c_text=leaky_ast_fn,
            compile_args=[*args, "-DFLAW_EARLY_RETURN_LEAK"],
            work_dir=tmp / "pico2",
            naive_pov_args=["oneshot_valid"],
            streamguard_args_list=[["chunked_bad"], ["abort_half"]],
            diff_args=["diff"],
        ),
        evaluate_c_candidate(
            name="pico_upstream_clean",
            harness_c=hfile,
            base_c_text=clean_ast_fn,
            patched_c_text=clean_ast_fn,
            compile_args=args,
            work_dir=tmp / "pico3",
            naive_pov_args=["oneshot_valid"],
            streamguard_args_list=[["chunked_bad"], ["abort_half"]],
            diff_args=["diff"],
        ),
    ]


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="sg_real_") as td:
        tmp = Path(td)
        all_results = [*bench_expat(tmp), *bench_hiredis(tmp), *bench_pico_stream(tmp)]
    print(json.dumps([asdict(r) for r in all_results], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
