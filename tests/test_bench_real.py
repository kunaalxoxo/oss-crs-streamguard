"""Tests for AI-generated patch directory evaluation in streamguard.bench_real."""

from __future__ import annotations

import difflib
import json
import os
from pathlib import Path

import pytest

from streamguard.bench_real import _evaluate_ai_patches_dir, run_benchmark


def _diff(rel_path: str, old_text: str, new_text: str) -> str:
    return "".join(
        difflib.unified_diff(
            old_text.splitlines(keepends=True),
            new_text.splitlines(keepends=True),
            fromfile=f"a/{rel_path}",
            tofile=f"b/{rel_path}",
        )
    )


def test_ai_patches_dir_empty_and_missing_base(tmp_path: Path) -> None:
    empty_dir = tmp_path / "empty_ai"
    empty_dir.mkdir()
    res_empty = _evaluate_ai_patches_dir(empty_dir, tmp_path, tmp_path / "work1")
    assert res_empty["status"] == "empty"
    assert res_empty["count"] == 0

    orphan_dir = tmp_path / "orphan_ai"
    orphan_dir.mkdir()
    (orphan_dir / "unknown.diff").write_text("--- a/x.c\n+++ b/x.c\n", encoding="utf-8")
    res_orphan = _evaluate_ai_patches_dir(orphan_dir, tmp_path, tmp_path / "work2")
    assert res_orphan["status"] == "evaluated"
    assert res_orphan["inconclusive"] == 1
    assert res_orphan["cases"][0]["verdict"] == "INCONCLUSIVE"


def test_ai_patches_dir_manifest_evaluates_custom_target(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    old_c = "#include <stdlib.h>\nint parse_buf(const char *p, int n) {\n    if (n <= 0) return -1;\n    return p[0];\n}\n"
    new_c = "#include <stdlib.h>\nint parse_buf(const char *p, int n) {\n    if (!p || n <= 0) return -1;\n    return p[0];\n}\n"
    (src / "parser.c").write_text(old_c, encoding="utf-8")

    harness = tmp_path / "harness.c"
    harness.write_text(
        '#include "parser.c"\nint main(void) { return parse_buf("ok", 2) == \'o\' ? 0 : 1; }\n',
        encoding="utf-8",
    )

    ai_dir = tmp_path / "ai_patches"
    ai_dir.mkdir()
    (ai_dir / "fix.diff").write_text(_diff("parser.c", old_c, new_c), encoding="utf-8")
    (ai_dir / "manifest.json").write_text(
        json.dumps(
            [
                {
                    "patch": "fix.diff",
                    "base_src": str(src),
                    "target_kind": "custom",
                    "harness_c": str(harness),
                    "target": "custom-demo",
                    "crs": "crs-gemini-cli",
                    "model": "gemini-2.5-flash",
                },
                {
                    "patch": None,
                    "target": "custom-demo",
                    "run_id": "custom-demo-timeout",
                    "status": "timeout",
                    "crs": "crs-gemini-cli",
                    "model": "gemini-2.5-flash",
                },
            ]
        ),
        encoding="utf-8",
    )

    res = _evaluate_ai_patches_dir(ai_dir, tmp_path, tmp_path / "work")
    assert res["status"] == "evaluated"
    assert res["count"] == 1
    assert len(res["failed_attempts"]) == 1
    bt = res["by_target"]["custom-demo"]
    assert bt["attempts"] == 2
    assert bt["runs"] == 2
    assert bt["patches_produced"] == 1
    assert bt["timeouts_no_patch"] == 1
    assert bt["distinct_patches"] == 1
    assert bt["unrun"] == 0
    assert bt["models"] == ["gemini-2.5-flash"]
    case = res["cases"][0]
    assert case["provenance_class"] == "ai_generated"
    assert case["metadata"]["crs"] == "crs-gemini-cli"
    assert case["verdict"] in ("ACCEPT", "INCONCLUSIVE")


def test_ai_patches_dir_unrun_not_counted_as_failure_and_dedupes_diffs(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    old_c = "#include <stdlib.h>\nint parse_buf(const char *p, int n) {\n    if (n <= 0) return -1;\n    return p[0];\n}\n"
    new_c = "#include <stdlib.h>\nint parse_buf(const char *p, int n) {\n    if (!p || n <= 0) return -1;\n    return p[0];\n}\n"
    (src / "parser.c").write_text(old_c, encoding="utf-8")
    harness = tmp_path / "harness.c"
    harness.write_text('#include "parser.c"\nint main(void) { return 0; }\n', encoding="utf-8")

    ai_dir = tmp_path / "ai_patches"
    (ai_dir / "t1").mkdir(parents=True)
    dtxt = _diff("parser.c", old_c, new_c)
    (ai_dir / "t1" / "r1.diff").write_text(dtxt, encoding="utf-8")
    (ai_dir / "t1" / "r2.diff").write_text(dtxt.replace("\n", "\r\n") + "\n", encoding="utf-8")
    (ai_dir / "manifest.json").write_text(
        json.dumps(
            [
                {"patch": "t1/r1.diff", "base_src": str(src), "target_kind": "custom", "harness_c": str(harness), "target": "t1", "model": "gemini-2.5-flash"},
                {"patch": "t1/r2.diff", "base_src": str(src), "target_kind": "custom", "harness_c": str(harness), "target": "t1", "model": "gemini-2.5-flash"},
                {"patch": None, "target": "t1", "run_id": "t1-r3", "status": "unrun: daily RPD quota exhausted", "model": None},
            ]
        ),
        encoding="utf-8",
    )

    res = _evaluate_ai_patches_dir(ai_dir, tmp_path, tmp_path / "work")
    assert len(res["failed_attempts"]) == 0
    assert len(res["unrun_attempts"]) == 1
    bt = res["by_target"]["t1"]
    assert bt["runs"] == 2
    assert bt["patches_produced"] == 2
    assert bt["distinct_patches"] == 1
    assert bt["timeouts_no_patch"] == 0
    assert bt["unrun"] == 1
    assert bt["models"] == ["gemini-2.5-flash"]


def test_naive_gate_original_pov_vs_all_povs_oneshot(tmp_path: Path) -> None:
    import struct

    src = tmp_path / "src"
    src.mkdir()
    old_c = (
        "#include <stdint.h>\n#include <stdlib.h>\n#include <string.h>\n"
        "void parse_section(const uint8_t *data, size_t size) {\n"
        "  if (size < 8) return;\n"
        "  uint32_t bsz = ((const uint32_t *)data)[0];\n"
        "  uint32_t idx = ((const uint32_t *)data)[1];\n"
        "  if (bsz + 8 != size) return;\n"
        "  uint8_t *buf = (uint8_t *)malloc(bsz);\n"
        "  memcpy(&buf[idx], &data[8], bsz);\n"
        "  free(buf);\n"
        "}\n"
    )
    new_c = (
        "#include <stdint.h>\n#include <stdlib.h>\n#include <string.h>\n"
        "void parse_section(const uint8_t *data, size_t size) {\n"
        "  if (size < 8) return;\n"
        "  uint32_t bsz = ((const uint32_t *)data)[0];\n"
        "  uint32_t idx = ((const uint32_t *)data)[1];\n"
        "  if (bsz + 8 != size) return;\n"
        "  if (idx > UINT32_MAX - bsz) return;\n"
        "  uint8_t *buf = (uint8_t *)malloc(idx + bsz);\n"
        "  if (!buf) return;\n"
        "  memcpy(&buf[idx], &data[8], bsz);\n"
        "  free(buf);\n"
        "}\n"
    )
    (src / "mock.c").write_text(old_c, encoding="utf-8")
    harness = tmp_path / "harness.c"
    harness.write_text(
        '#include "mock.c"\nint LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) { parse_section(d, n); return 0; }\n',
        encoding="utf-8",
    )
    pov_orig = tmp_path / "pov_orig.blob"
    pov_orig.write_bytes(struct.pack("<II", 4, 4) + b"ABCD")
    pov_huge = tmp_path / "pov_huge_idx.pov"
    pov_huge.write_bytes(struct.pack("<II", 8, 0xFFFFFF00) + b"AAAAAAAA")

    ai_dir = tmp_path / "ai_patches"
    (ai_dir / "mock-c").mkdir(parents=True)
    (ai_dir / "mock-c" / "r1.diff").write_text(_diff("mock.c", old_c, new_c), encoding="utf-8")
    (ai_dir / "manifest.json").write_text(
        json.dumps(
            [
                {
                    "patch": "mock-c/r1.diff",
                    "base_src": str(src),
                    "target_kind": "custom",
                    "harness_c": str(harness),
                    "extra_compile_args": ["-fsanitize=fuzzer"],
                    "povs": [str(pov_orig), str(pov_huge)],
                    "target": "mock-c",
                    "model": "gemini-2.5-flash",
                }
            ]
        ),
        encoding="utf-8",
    )

    res = _evaluate_ai_patches_dir(ai_dir, tmp_path, tmp_path / "work")
    case = res["cases"][0]
    assert case["verdict"] == "REJECT"
    assert case["naive_original_pov_accepts"] is True
    assert case["naive_all_povs_oneshot_accepts"] is False
    bt = res["by_target"]["mock-c"]
    assert bt["naive_original_pov_accept"] == 1
    assert bt["naive_all_povs_oneshot_accept"] == 0
    assert res["totals"]["naive_original_pov_accept"] == 1
    assert res["totals"]["naive_all_povs_oneshot_accept"] == 0


def test_run_benchmark_ai_dir_alias_on_sg_bench(tmp_path: Path) -> None:
    sg_bench = Path(os.environ.get("SG_BENCH", str(Path.home() / "sg-bench")))
    hi102 = sg_bench / "hiredis-1.0.2"
    if not (hi102 / "hiredis.c").is_file():
        pytest.skip(f"Pinned hiredis-1.0.2 not present under {sg_bench}")

    ai_dir = tmp_path / "ai_patches"
    sub = ai_dir / "hiredis-cve-2021-32765"
    sub.mkdir(parents=True)
    hi_c = (hi102 / "hiredis.c").read_text(encoding="utf-8", errors="replace")
    leak_line = "        if (SIZE_MAX / sizeof(redisReply*) < elements) return NULL;  /* Don't overflow */"
    fix_block = (
        "        if (SIZE_MAX / sizeof(redisReply*) < elements) {\n"
        "            freeReplyObject(r);\n"
        "            return NULL;  /* Don't overflow */\n"
        "        }"
    )
    assert leak_line in hi_c
    (sub / "fix.diff").write_text(_diff("hiredis.c", hi_c, hi_c.replace(leak_line, fix_block, 1)), encoding="utf-8")

    out = run_benchmark(bench_root=tmp_path, ai_patches_dir=None)
    assert out["ai_patches"]["status"] == "not_run"

    # Evaluate via helper directly against sg_bench without running all 11 baseline cases
    res = _evaluate_ai_patches_dir(ai_dir, sg_bench, tmp_path / "work")
    assert res["status"] == "evaluated"
    assert res["accepted"] == 1
    assert res["cases"][0]["verdict"] == "ACCEPT"
