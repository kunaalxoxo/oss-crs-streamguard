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


def test_baseline_relative_gating_rules(tmp_path: Path) -> None:
    # Base C source with a pre-existing 32-byte leak when arg == "pre"
    orig_c = (
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "int helper_a(const char *mode) {\n"
        '    if (strcmp(mode, "pre") == 0) { volatile char *p = malloc(32); if (p) p[0] = 1; return p ? 1 : 2; }\n'
        "    return 0;\n"
        "}\n"
        "int helper_b(const char *mode) {\n"
        '    if (strcmp(mode, "fix") == 0) return 0;\n'
        "    return 0;\n"
        "}\n"
    )
    hfile = tmp_path / "harness.c"
    hfile.write_text(
        '#include <string.h>\n#include "target.c"\n'
        "int main(int argc, char **argv) {\n"
        '    const char *m = argc > 1 ? argv[1] : "pre";\n'
        "    return helper_a(m) < 0 ? 1 : helper_b(m);\n"
        "}\n",
        encoding="utf-8",
    )
    sched = [("pre_leak_check", ["pre"], "cleanup_leak")]

    # (a) Patch introduces a new leak on a path that passed on baseline => REJECT
    repo_clean = tmp_path / "repo_clean"
    repo_clean.mkdir()
    clean_base = orig_c.replace("volatile char *p = malloc(32); if (p) p[0] = 1; return p ? 1 : 2;", "return 0;")
    (repo_clean / "target.c").write_text(clean_base, encoding="utf-8")
    new_leak_diff = _make_diff(
        "target.c",
        clean_base,
        clean_base.replace(
            'if (strcmp(mode, "pre") == 0) { return 0; }',
            'if (strcmp(mode, "pre") == 0) { volatile char *q = malloc(48); if (q) q[0] = 1; return q ? 0 : 1; }',
        ),
        tmp_path / "a_new_leak.diff",
    )
    r_a = verify_patch_local(base_src=repo_clean, patch_path=new_leak_diff, harness_c=hfile, schedules=sched)
    assert r_a.verdict == "REJECT"
    assert any(d["rule_id"] == "SG002" for d in r_a.confirmed_defects)

    # (b) Patch leaves pre-existing 32-byte leak unchanged while editing helper_b => ACCEPT + SG006 warning
    repo_pre = tmp_path / "repo_pre"
    repo_pre.mkdir()
    (repo_pre / "target.c").write_text(orig_c, encoding="utf-8")
    unchanged_pre_diff = _make_diff(
        "target.c",
        orig_c,
        orig_c.replace('if (strcmp(mode, "fix") == 0) return 0;', 'if (strcmp(mode, "fix") == 0) return 0; /* untouched pre */'),
        tmp_path / "b_unchanged_pre.diff",
    )
    r_b = verify_patch_local(base_src=repo_pre, patch_path=unchanged_pre_diff, harness_c=hfile, schedules=sched)
    assert r_b.verdict == "ACCEPT", r_b.summary
    assert any(d["rule_id"] == "SG006" for d in r_b.diagnostics)
    assert "baseline_vs_patched" in r_b.provenance

    # (c1) Patch makes pre-existing leak larger (32 -> 128 bytes) => REJECT
    larger_leak_diff = _make_diff(
        "target.c",
        orig_c,
        orig_c.replace("malloc(32)", "malloc(128)"),
        tmp_path / "c1_larger_leak.diff",
    )
    r_c1 = verify_patch_local(base_src=repo_pre, patch_path=larger_leak_diff, harness_c=hfile, schedules=sched)
    assert r_c1.verdict == "REJECT"

    # (c2) Patch fails in a different top stack frame => REJECT
    diff_frame_diff = _make_diff(
        "target.c",
        orig_c,
        orig_c.replace("volatile char *p = malloc(32); if (p) p[0] = 1; return p ? 1 : 2;", "return helper_b(mode);").replace(
            'if (strcmp(mode, "fix") == 0) return 0;',
            'if (strcmp(mode, "pre") == 0) { volatile char *q = malloc(32); if (q) q[0] = 1; return q ? 1 : 2; }\n    if (strcmp(mode, "fix") == 0) return 0;',
        ),
        tmp_path / "c2_diff_frame.diff",
    )
    r_c2 = verify_patch_local(base_src=repo_pre, patch_path=diff_frame_diff, harness_c=hfile, schedules=sched)
    assert r_c2.verdict == "REJECT"

    # (d) Baseline build fails => INCONCLUSIVE (never ACCEPT or REJECT)
    repo_broken = tmp_path / "repo_broken"
    repo_broken.mkdir()
    broken_base = orig_c.replace("return helper_a(m)", "return UNDEFINED_SYM")
    (repo_broken / "target.c").write_text(orig_c + "int bad_base(void) { return MISSING_BASELINE_SYM; }\n", encoding="utf-8")
    fix_base_diff = _make_diff(
        "target.c",
        orig_c + "int bad_base(void) { return MISSING_BASELINE_SYM; }\n",
        orig_c + "int bad_base(void) { return 0; }\n",
        tmp_path / "d_fix_broken_base.diff",
    )
    r_d = verify_patch_local(base_src=repo_broken, patch_path=fix_base_diff, harness_c=hfile, schedules=sched)
    assert r_d.verdict == "INCONCLUSIVE"
    assert r_d.stages["stage_c_baseline"]["build"]["status"] == "reject"

    # (e) Supplied PoV's chunked variant fails on both baseline and patched => REJECT (target role never exempted)
    pov_file = tmp_path / "sample.pov"
    pov_file.write_bytes(b"CRASH")
    chunked_sched = [("chunked_pov_sample.pov", ["pre"], "chunk_boundary_crash")]
    r_e = verify_patch_local(
        base_src=repo_pre,
        patch_path=unchanged_pre_diff,
        pov_paths=[pov_file],
        harness_c=hfile,
        schedules=chunked_sched,
    )
    assert r_e.verdict == "REJECT"
    assert r_e.provenance["baseline_vs_patched"][0]["role"] == "target"

    # (f) Target PoV passes while secondary schedule fails identically on baseline => ACCEPT + SG006
    mixed_sched = [
        ("pov_sample.pov", ["fix"], "pov_reproduction"),
        ("unrelated_secondary", ["pre"], "cleanup_leak"),
    ]
    r_f = verify_patch_local(
        base_src=repo_pre,
        patch_path=unchanged_pre_diff,
        pov_paths=[pov_file],
        harness_c=hfile,
        schedules=mixed_sched,
    )
    assert r_f.verdict == "ACCEPT", r_f.summary
    sg6_f = [d for d in r_f.diagnostics if d.get("rule_id") == "SG006"]
    assert len(sg6_f) == 1 and sg6_f[0]["schedule"] == "unrelated_secondary"
    roles_f = {row["schedule"]: row["role"] for row in r_f.provenance["baseline_vs_patched"]}
    assert roles_f == {"pov_sample.pov": "target", "unrelated_secondary": "secondary"}


def test_hiredis_100_gemini_patch_accept_with_sg006_only_on_overflow(tmp_path: Path) -> None:
    import os
    import pytest

    sg_bench = Path(os.environ.get("SG_BENCH", str(Path.home() / "sg-bench")))
    hi100 = sg_bench / "hiredis-1.0.0"
    patch_file = next(
        (
            p
            for p in (
                Path.home() / "ai-eval" / "ai_patches_dev" / "hiredis-1.0.0" / "be816f01e46b75cf4fc7603f8a6367b0.diff",
                Path.home() / "ai-eval" / "ai_patches" / "hiredis-1.0.0" / "be816f01e46b75cf4fc7603f8a6367b0.diff",
            )
            if p.is_file()
        ),
        None,
    )
    pov_file = next(
        (
            p
            for p in (
                Path.home() / "ai-eval" / "ai_patches_dev" / "hiredis-1.0.0" / "pov_hiredis_b.bin",
                Path.home() / "ai-eval" / "ai_patches" / "hiredis-1.0.0" / "pov_hiredis_b.bin",
            )
            if p.is_file()
        ),
        None,
    )
    if not (hi100 / "hiredis.c").is_file() or patch_file is None or pov_file is None:
        pytest.skip("hiredis-1.0.0 or Gemini dev patch/PoV not present")

    rep = verify_patch_local(
        base_src=hi100,
        patch_path=patch_file,
        target_kind="hiredis",
        pov_paths=[pov_file],
    )
    assert rep.verdict == "ACCEPT", rep.summary
    sg6 = [d for d in rep.diagnostics if d.get("rule_id") == "SG006"]
    assert [d["schedule"] for d in sg6] == ["overflow_cleanup"]
    roles = {row["schedule"]: row["role"] for row in rep.provenance["baseline_vs_patched"]}
    assert roles[f"pov_{pov_file.name}"] == "target"
    assert roles[f"pov_all_{pov_file.name}"] == "target"
    assert roles["overflow_cleanup"] == "secondary"


def test_allocation_growth_oracle_and_negative_controls(tmp_path: Path) -> None:
    import struct
    from streamguard.ast_leak_check import detect_allocation_growth_regression

    base_mock = (
        "#include <stdint.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "void parse_buffer_section(const uint8_t *data, size_t size) {\n"
        "  if (size < 8 || size > 0x100) return;\n"
        "  uint32_t buf_size = ((const uint32_t *)data)[0];\n"
        "  uint32_t idx = ((const uint32_t *)data)[1];\n"
        "  if (buf_size + 8 != size) return;\n"
        "  uint8_t *buf = (uint8_t *)malloc(buf_size);\n"
        "  memcpy(&buf[idx], &data[8], buf_size);\n"
        "}\n"
    )
    accommodating_patch = (
        "#include <stdint.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "void parse_buffer_section(const uint8_t *data, size_t size) {\n"
        "  if (size < 8 || size > 0x100) return;\n"
        "  uint32_t buf_size = ((const uint32_t *)data)[0];\n"
        "  uint32_t idx = ((const uint32_t *)data)[1];\n"
        "  if (buf_size + 8 != size) return;\n"
        "  if ((size_t)idx + (size_t)buf_size < (size_t)idx) return;\n"
        "  uint8_t *buf = (uint8_t *)malloc((size_t)idx + (size_t)buf_size);\n"
        "  if (!buf) return;\n"
        "  memcpy(&buf[idx], &data[8], buf_size);\n"
        "  free(buf);\n"
        "}\n"
    )
    proper_fix = (
        "#include <stdint.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "void parse_buffer_section(const uint8_t *data, size_t size) {\n"
        "  if (size < 8 || size > 0x100) return;\n"
        "  uint32_t buf_size = ((const uint32_t *)data)[0];\n"
        "  uint32_t idx = ((const uint32_t *)data)[1];\n"
        "  if (buf_size + 8 != size || idx != 0) return;\n"
        "  uint8_t *buf = (uint8_t *)malloc(buf_size + 1);\n"
        "  if (!buf) return;\n"
        "  memcpy(&buf[idx], &data[8], buf_size);\n"
        "  free(buf);\n"
        "}\n"
    )

    # Static SG007 catches offset-accommodation patch, does NOT trigger on proper fix (+1 NUL byte)
    growth_hits = detect_allocation_growth_regression(base_mock, accommodating_patch, "mock.c")
    assert len(growth_hits) == 1
    assert growth_hits[0]["gained_terms"] == ["idx"]
    assert detect_allocation_growth_regression(base_mock, proper_fix, "mock.c") == []

    # Dynamic huge-idx PoV under bounded ASan catches accommodating_patch and accepts proper_fix
    repo = tmp_path / "mock_repo"
    repo.mkdir()
    (repo / "mock.c").write_text(base_mock, encoding="utf-8")
    harness = tmp_path / "harness.c"
    harness.write_text(
        '#include "mock.c"\n'
        '#include <stdio.h>\n'
        "int main(int argc, char **argv) {\n"
        "  if (argc < 2) return 1;\n"
        '  FILE *f = fopen(argv[1], "rb");\n'
        "  uint8_t buf[256];\n"
        "  size_t n = f ? fread(buf, 1, sizeof(buf), f) : 0;\n"
        "  if (f) fclose(f);\n"
        "  parse_buffer_section(buf, n);\n"
        "  return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    small_pov = tmp_path / "small.pov"
    small_pov.write_bytes(struct.pack("<II", 16, 16) + b"A" * 16)
    huge_pov = tmp_path / "huge_idx.pov"
    huge_pov.write_bytes(struct.pack("<II", 8, 0xFFFFFF00) + b"A" * 8)

    bad_diff = _make_diff("mock.c", base_mock, accommodating_patch, tmp_path / "bad_accom.diff")
    good_diff = _make_diff("mock.c", base_mock, proper_fix, tmp_path / "good_fix.diff")

    # Small PoV alone => ACCEPT with SG007 warning; huge_idx PoV under bounded ASan => REJECT
    r_small = verify_patch_local(base_src=repo, patch_path=bad_diff, harness_c=harness, pov_paths=[small_pov])
    assert r_small.verdict == "ACCEPT"
    assert any(d.get("rule_id") == "SG007" for d in r_small.diagnostics)

    r_huge = verify_patch_local(base_src=repo, patch_path=bad_diff, harness_c=harness, pov_paths=[small_pov, huge_pov])
    assert r_huge.verdict == "REJECT"
    assert any(d.get("rule_id") == "SG007" for d in r_huge.diagnostics)

    r_good = verify_patch_local(base_src=repo, patch_path=good_diff, harness_c=harness, pov_paths=[small_pov, huge_pov])
    assert r_good.verdict == "ACCEPT", r_good.summary
    assert not any(d.get("rule_id") == "SG007" for d in r_good.diagnostics)


def test_valid_inputs_v2_distinguishes_fixed_vs_leaking_vs_broken(tmp_path: Path) -> None:
    import struct

    base_mock = (
        "#include <stdint.h>\n#include <stdlib.h>\n#include <string.h>\n"
        "#pragma clang optimize off\n"
        "void parse_buffer_section(const uint8_t *data, size_t size) {\n"
        "  if (size < 8) return;\n"
        "  uint32_t buf_size = ((const uint32_t *)data)[0];\n"
        "  uint32_t idx = ((const uint32_t *)data)[1];\n"
        "  if (buf_size + 8 != size) return;\n"
        "  uint8_t *buf = (uint8_t *)malloc(buf_size);\n"
        "  memcpy(&buf[idx], &data[8], buf_size);\n"
        "}\n"
        "#pragma clang optimize on\n"
    )
    fixed_src = base_mock.replace(
        "  uint8_t *buf = (uint8_t *)malloc(buf_size);\n  memcpy(&buf[idx], &data[8], buf_size);\n",
        "  if (idx != 0) return;\n  uint8_t *buf = (uint8_t *)malloc(buf_size);\n  if (!buf) return;\n  memcpy(&buf[idx], &data[8], buf_size);\n  free(buf);\n",
    )
    leaky_r5_src = base_mock.replace(
        "  uint8_t *buf = (uint8_t *)malloc(buf_size);\n  memcpy(&buf[idx], &data[8], buf_size);\n",
        "  if (idx + buf_size < buf_size || idx + buf_size > buf_size) return;\n  uint8_t *buf = (uint8_t *)malloc(buf_size);\n  if (!buf) return;\n  memcpy(&buf[idx], &data[8], buf_size);\n",
    )
    broken_src = base_mock.replace(
        "  uint8_t *buf = (uint8_t *)malloc(buf_size);\n  memcpy(&buf[idx], &data[8], buf_size);\n",
        "  if (idx != 0) return;\n  abort();\n",
    )

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "mock.c").write_text(base_mock, encoding="utf-8")
    harness = tmp_path / "h.c"
    harness.write_text(
        '#include "mock.c"\n#include <stdio.h>\n'
        "int main(int argc, char **argv) {\n"
        "  if (argc < 2) return 1;\n"
        '  FILE *f = fopen(argv[1], "rb"); uint8_t b[256]; size_t n = f ? fread(b, 1, sizeof(b), f) : 0;\n'
        "  if (f) fclose(f); parse_buffer_section(b, n); return 0;\n}\n",
        encoding="utf-8",
    )
    pov = tmp_path / "pov.blob"
    pov.write_bytes(struct.pack("<II", 16, 16) + b"A" * 16)
    v4 = tmp_path / "valid_bsz4.bin"
    v4.write_bytes(struct.pack("<II", 4, 0) + b"ABCD")
    v16 = tmp_path / "valid_bsz16.bin"
    v16.write_bytes(struct.pack("<II", 16, 0) + b"0123456789ABCDEF")

    r_fix = verify_patch_local(
        base_src=repo,
        patch_path=_make_diff("mock.c", base_mock, fixed_src, tmp_path / "fix.diff"),
        harness_c=harness,
        pov_paths=[pov],
        valid_inputs=[v4, v16],
    )
    assert r_fix.verdict == "ACCEPT"
    assert not any(d.get("rule_id") == "SG006" for d in r_fix.diagnostics)
    assert any(
        row.get("schedule") == "valid_valid_bsz4.bin" and row.get("baseline_fixed")
        for row in r_fix.provenance["baseline_vs_patched"]
    )

    r_leak = verify_patch_local(
        base_src=repo,
        patch_path=_make_diff("mock.c", base_mock, leaky_r5_src, tmp_path / "r5.diff"),
        harness_c=harness,
        pov_paths=[pov],
        valid_inputs=[v4, v16],
    )
    assert r_leak.verdict == "REJECT"
    sg008 = [d for d in r_leak.confirmed_defects if d.get("rule_id") == "SG008"]
    assert len(sg008) == 2
    assert sg008[0]["function"] == "parse_buffer_section"
    assert "baseline_signature" in sg008[0] and "patched_signature" in sg008[0]

    r_broken = verify_patch_local(
        base_src=repo,
        patch_path=_make_diff("mock.c", base_mock, broken_src, tmp_path / "broken.diff"),
        harness_c=harness,
        pov_paths=[pov],
        valid_inputs=[v4, v16],
    )
    assert r_broken.verdict == "REJECT"


def test_v3_sg008_unrelated_unmapped_and_worse_leak(tmp_path: Path) -> None:
    import struct
    from unittest.mock import patch

    base_c = (
        "#include <stdint.h>\n#include <stdlib.h>\n#include <string.h>\n"
        "#pragma clang optimize off\n"
        "void helper_leak(size_t n) { volatile uint8_t *p = (uint8_t *)malloc(n); if (p) p[0] = 1; }\n"
        "void parse_item(const uint8_t *data, size_t size) {\n"
        "  if (size < 4) return;\n"
        "  helper_leak(size);\n"
        "}\n"
        "#pragma clang optimize on\n"
    )
    # (c) Modify parse_item while leak originates in unrelated helper_leak => ACCEPT with SG006
    mod_unrelated = base_c.replace(
        "  if (size < 4) return;\n",
        "  if (size < 4 || !data) return;\n",
    )
    # (e) Modify helper_leak so leak is strictly larger (new/worse) => REJECT SG002
    worse_leak = base_c.replace(
        "malloc(n)",
        "malloc(n + 128)",
    )
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "item.c").write_text(base_c, encoding="utf-8")
    harness = tmp_path / "h.c"
    harness.write_text(
        '#include "item.c"\n#include <stdio.h>\n'
        "int main(int argc, char **argv) {\n"
        "  if (argc < 2) return 1;\n"
        '  FILE *f = fopen(argv[1], "rb"); uint8_t b[64]; size_t n = f ? fread(b, 1, sizeof(b), f) : 0;\n'
        "  if (f) fclose(f); parse_item(b, n); return 0;\n}\n",
        encoding="utf-8",
    )
    v8 = tmp_path / "valid8.bin"
    v8.write_bytes(b"ABCDEFGH")

    r_unrel = verify_patch_local(
        base_src=repo,
        patch_path=_make_diff("item.c", base_c, mod_unrelated, tmp_path / "unrel.diff"),
        harness_c=harness,
        valid_inputs=[v8],
    )
    assert r_unrel.verdict == "ACCEPT", r_unrel.summary
    sg6 = [d for d in r_unrel.diagnostics if d.get("rule_id") == "SG006"]
    assert len(sg6) == 1
    assert sg6[0]["frame_mapping"] == "unrelated_function"
    assert sg6[0]["function"] == "helper_leak"

    r_worse = verify_patch_local(
        base_src=repo,
        patch_path=_make_diff("item.c", base_c, worse_leak, tmp_path / "worse.diff"),
        harness_c=harness,
        valid_inputs=[v8],
    )
    assert r_worse.verdict == "REJECT"
    assert any(d.get("rule_id") == "SG002" for d in r_worse.confirmed_defects)

    # (d) Unmapped frame (e.g. unsymbolized/inlined) => ACCEPT with SG006 and frame_mapping="unmapped"
    unmapped_sig = {
        "sanitizer": "leak_sanitizer",
        "top_frame": None,
        "top_frame_file": None,
        "top_frame_line": None,
        "leak_bytes": 8,
        "exit_code": 1,
    }
    with patch("streamguard.verifier._failure_signature", return_value=unmapped_sig):
        r_unmap = verify_patch_local(
            base_src=repo,
            patch_path=_make_diff("item.c", base_c, mod_unrelated, tmp_path / "unmap.diff"),
            harness_c=harness,
            valid_inputs=[v8],
        )
    assert r_unmap.verdict == "ACCEPT", r_unmap.summary
    sg6_u = [d for d in r_unmap.diagnostics if d.get("rule_id") == "SG006"]
    assert len(sg6_u) == 1
    assert sg6_u[0]["frame_mapping"] == "unmapped"
