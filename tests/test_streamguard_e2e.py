"""End-to-end unit and failure-mode tests for streamguard_chunk.h and verifier.py."""

from __future__ import annotations

import difflib
import subprocess
from pathlib import Path

from streamguard.verifier import check_ast_leak_regression, evaluate_c_candidate, verify_patch_local


def _make_diff(rel: str, old: str, new: str, out: Path) -> Path:
    diff = "".join(
        difflib.unified_diff(
            old.splitlines(keepends=True),
            new.splitlines(keepends=True),
            fromfile=f"a/{rel}",
            tofile=f"b/{rel}",
        )
    )
    out.write_text(diff, encoding="utf-8")
    return out


def test_chunk_header_all_schedules_empty_custom_boundaries_and_reset(tmp_path: Path) -> None:
    hdr = Path(__file__).resolve().parents[1] / "streamguard" / "c_harness"
    c_file = tmp_path / "test_sched.c"
    c_file.write_text(
        r"""
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "streamguard_chunk.h"

typedef struct {
    char out[256];
    size_t len;
    int chunks;
    int saw_final;
    int saw_zero_nonfinal;
    int resets;
} Acc;

static int collect(void *ctx, const uint8_t *chunk, size_t len, int is_final) {
    Acc *a = (Acc *)ctx;
    if (len == 0 && !is_final) a->saw_zero_nonfinal++;
    if (len > 0) {
        memcpy(a->out + a->len, chunk, len);
        a->len += len;
    }
    a->chunks++;
    if (is_final) a->saw_final = 1;
    return 0;
}

static int reset_fn(void *ctx) {
    Acc *a = (Acc *)ctx;
    a->resets++;
    a->len = 0;
    return 0;
}

int main(void) {
    const char *msg = "<a>hello</a>\n<b>world</b>";
    size_t n = strlen(msg);
    Acc a0 = {0}, a1 = {0}, a2 = {0}, a3 = {0}, ad = {0}, az = {0}, aa = {0}, ab = {0}, ae = {0};
    assert(sg_feed_schedule(SG_SCHED_ONESHOT, (const uint8_t *)msg, n, collect, &a0) == 0);
    assert(sg_feed_schedule(SG_SCHED_1BYTE, (const uint8_t *)msg, n, collect, &a1) == 0);
    assert(sg_feed_schedule(SG_SCHED_2BYTE, (const uint8_t *)msg, n, collect, &a2) == 0);
    assert(sg_feed_schedule(SG_SCHED_3BYTE, (const uint8_t *)msg, n, collect, &a3) == 0);
    assert(sg_feed_schedule(SG_SCHED_DELIM, (const uint8_t *)msg, n, collect, &ad) == 0);
    assert(sg_feed_schedule(SG_SCHED_ZERO_LEN, (const uint8_t *)msg, n, collect, &az) == 0);
    assert(sg_feed_schedule(SG_SCHED_ABORT_HALF, (const uint8_t *)msg, n, collect, &aa) == 0);

    size_t cuts[4] = {5, 5, 13, 99};
    assert(sg_feed_boundaries((const uint8_t *)msg, n, cuts, 4, 0, collect, &ab) == 0);
    assert(sg_feed_schedule(SG_SCHED_ZERO_LEN, NULL, 0, collect, &ae) == 0);
    assert(sg_run_reset_cycle((const uint8_t *)msg, n, (const uint8_t *)msg, n, collect, reset_fn, &aa) == 0);

    assert(a0.len == n && a1.len == n && a2.len == n && a3.len == n && ad.len == n && az.len == n && ab.len == n);
    assert(memcmp(a0.out, a1.out, n) == 0);
    assert(memcmp(a0.out, az.out, n) == 0);
    assert(memcmp(a0.out, ab.out, n) == 0);
    assert(a0.chunks == 1 && a1.chunks == (int)n && ad.chunks > 1);
    assert(az.saw_zero_nonfinal >= 1 && ab.chunks == 3);
    assert(ae.len == 0 && ae.saw_final == 1);
    assert(aa.resets == 1);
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


def test_verifier_failure_modes_and_inconclusive_paths(tmp_path: Path) -> None:
    base_src = tmp_path / "repo"
    base_src.mkdir()
    orig = "int target_fn(int x) { return x + 1; }\n"
    (base_src / "target.c").write_text(orig, encoding="utf-8")

    # 1. Malformed patch -> REJECT
    bad_fmt = tmp_path / "malformed.diff"
    bad_fmt.write_text("not a patch", encoding="utf-8")
    r_bad = verify_patch_local(base_src=base_src, patch_path=bad_fmt)
    assert r_bad.verdict == "REJECT"
    assert r_bad.stages["stage_a_patch"]["reason"] == "invalid_or_empty_patch"

    # 2. Unapplicable patch -> REJECT
    mismatch = _make_diff("target.c", "int missing_fn(void) { return 0; }\n", "int missing_fn(void) { return 1; }\n", tmp_path / "mismatch.diff")
    r_mis = verify_patch_local(base_src=base_src, patch_path=mismatch)
    assert r_mis.verdict == "REJECT"
    assert r_mis.stages["stage_a_patch"]["reason"] == "patch_apply_failed"

    # 3. Compile / build error -> REJECT (never falls back to unpatched build!)
    syntax_err = _make_diff("target.c", orig, "int target_fn(int x) { return DOES_NOT_EXIST; }\n", tmp_path / "compile_err.diff")
    custom_h = tmp_path / "custom_harness.c"
    custom_h.write_text(
        '#include "target.c"\nint main(void) { return target_fn(1) == 2 ? 0 : 1; }\n',
        encoding="utf-8",
    )
    r_comp = verify_patch_local(base_src=base_src, patch_path=syntax_err, harness_c=custom_h)
    assert r_comp.verdict == "REJECT"
    assert r_comp.stages["stage_c_build"]["reason"] == "build_failed"

    # 4. Unsupported target without custom harness -> INCONCLUSIVE (never PASS!)
    valid_patch = _make_diff("target.c", orig, "int target_fn(int x) { return x + 2; }\n", tmp_path / "valid.diff")
    r_unsup = verify_patch_local(base_src=base_src, patch_path=valid_patch)
    assert r_unsup.verdict == "INCONCLUSIVE"

    # 5. Subprocess timeout -> INCONCLUSIVE (never ACCEPT!)
    slow_h = tmp_path / "slow_harness.c"
    slow_h.write_text(
        "#include <unistd.h>\nint main(void) { sleep(3); return 0; }\n",
        encoding="utf-8",
    )
    r_timeout = verify_patch_local(
        base_src=base_src,
        patch_path=valid_patch,
        harness_c=slow_h,
        timeout_sec=0.2,
    )
    assert r_timeout.verdict == "INCONCLUSIVE"
    assert r_timeout.stages["stage_c_sanitizer"]["runs"][0]["exit_code"] == 124

    # 6. Clean custom harness -> ACCEPT with binary provenance recorded
    r_clean = verify_patch_local(
        base_src=base_src,
        patch_path=valid_patch,
        harness_c=tmp_path / "ok_h.c" if False else (tmp_path / "ok_harness.c"),
    ) if False else None
    assert r_clean is None
    ok_h = tmp_path / "ok_harness.c"
    ok_h.write_text('#include "target.c"\nint main(void) { return target_fn(1) == 3 ? 0 : 1; }\n', encoding="utf-8")
    r_ok = verify_patch_local(base_src=base_src, patch_path=valid_patch, harness_c=ok_h)
    assert r_ok.verdict == "ACCEPT"
    assert r_ok.provenance.get("rebuilt_binary_sha256")
    assert r_ok.provenance.get("patch_sha256")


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
