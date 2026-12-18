"""End-to-end tests for streamguard_chunk.h schedules and verifier gate."""

import subprocess
from pathlib import Path

from streamguard.verifier import check_ast_leak_regression, evaluate_c_candidate


def test_chunk_header_schedules_and_equivalence(tmp_path: Path) -> None:
    hdr = Path(__file__).resolve().parents[1] / "streamguard" / "c_harness"
    c_file = tmp_path / "test_sched.c"
    c_file.write_text(
        r"""
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "streamguard_chunk.h"

typedef struct {
    char out[128];
    size_t len;
    int chunks;
    int saw_final;
} Acc;

static int collect(void *ctx, const uint8_t *chunk, size_t len, int is_final) {
    Acc *a = (Acc *)ctx;
    memcpy(a->out + a->len, chunk, len);
    a->len += len;
    a->chunks++;
    if (is_final) a->saw_final = 1;
    return 0;
}

int main(void) {
    const char *msg = "<a>hello</a>\n<b>world</b>";
    size_t n = strlen(msg);
    Acc a0 = {0}, a1 = {0}, a2 = {0}, a3 = {0}, ad = {0}, aa = {0};
    sg_feed_schedule(SG_SCHED_ONESHOT, (const uint8_t *)msg, n, collect, &a0);
    sg_feed_schedule(SG_SCHED_1BYTE, (const uint8_t *)msg, n, collect, &a1);
    sg_feed_schedule(SG_SCHED_2BYTE, (const uint8_t *)msg, n, collect, &a2);
    sg_feed_schedule(SG_SCHED_3BYTE, (const uint8_t *)msg, n, collect, &a3);
    sg_feed_schedule(SG_SCHED_DELIM, (const uint8_t *)msg, n, collect, &ad);
    sg_feed_schedule(SG_SCHED_ABORT_HALF, (const uint8_t *)msg, n, collect, &aa);

    assert(a0.len == n && a1.len == n && a2.len == n && a3.len == n && ad.len == n);
    assert(memcmp(a0.out, a1.out, n) == 0);
    assert(memcmp(a0.out, a2.out, n) == 0);
    assert(memcmp(a0.out, a3.out, n) == 0);
    assert(memcmp(a0.out, ad.out, n) == 0);
    assert(a0.chunks == 1 && a1.chunks == (int)n && ad.chunks > 1);
    assert(a0.saw_final == 1 && a1.saw_final == 1 && aa.saw_final == 0);
    return 0;
}
""",
        encoding="utf-8",
    )
    bin_path = tmp_path / "test_sched"
    cc = subprocess.run(
        ["clang", str(c_file), f"-I{hdr}", "-fsanitize=address,undefined", "-o", str(bin_path)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert cc.returncode == 0, cc.stderr
    run = subprocess.run([str(bin_path)], check=False, capture_output=True, text=True)
    assert run.returncode == 0, run.stderr


def test_ast_regression_catches_newly_introduced_early_return_leak() -> None:
    before = """
    #include <stdlib.h>
    char *parse(size_t n) {
        char *buf = malloc(n + 1);
        if (!buf) return NULL;
        return buf;
    }
    """
    after = """
    #include <stdlib.h>
    char *parse(size_t n) {
        char *buf = malloc(n + 1);
        if (!buf) return NULL;
        if (n > 100) return NULL;
        return buf;
    }
    """
    leaks = check_ast_leak_regression(before, after)
    assert len(leaks) == 1
    assert leaks[0].variable == "buf"


def test_verifier_rejects_lsan_abort_leak_and_accepts_clean_fix(tmp_path: Path) -> None:
    c_src = r"""
#include <stdlib.h>
#include <string.h>
int parse_msg(const char *s, int abort_early) {
    char *tmp = malloc(32);
    if (!tmp) return -1;
    memcpy(tmp, "ok", 3);
    if (abort_early) {
#ifndef CLEAN_FIX
        return -1;
#else
        free(tmp);
        return -1;
#endif
    }
    free(tmp);
    return 0;
}
int main(int argc, char **argv) {
    return parse_msg("x", argc > 1 && strcmp(argv[1], "abort") == 0) == 0 ? 0 : 0;
}
"""
    hfile = tmp_path / "m.c"
    hfile.write_text(c_src, encoding="utf-8")
    leaky = evaluate_c_candidate(
        name="leaky",
        harness_c=hfile,
        base_c_text="int parse_msg(const char *s, int a) { return 0; }",
        patched_c_text=c_src.replace("#ifndef CLEAN_FIX", "").replace("#else", "/*").replace("#endif", "*/"),
        compile_args=[],
        work_dir=tmp_path / "w1",
        naive_pov_args=["normal"],
        streamguard_args_list=[["abort"]],
    )
    assert leaky.naive_pov_accepts is True
    assert leaky.streamguard_accepts is False

    clean_src = """
    #include <stdlib.h>
    int parse_msg(const char *s, int abort_early) {
        char *tmp = malloc(32);
        if (!tmp) return -1;
        if (abort_early) { free(tmp); return -1; }
        free(tmp);
        return 0;
    }
    """
    clean = evaluate_c_candidate(
        name="clean",
        harness_c=hfile,
        base_c_text="int parse_msg(const char *s, int a) { return 0; }",
        patched_c_text=clean_src,
        compile_args=["-DCLEAN_FIX"],
        work_dir=tmp_path / "w2",
        naive_pov_args=["normal"],
        streamguard_args_list=[["abort"]],
    )
    assert clean.streamguard_accepts is True
