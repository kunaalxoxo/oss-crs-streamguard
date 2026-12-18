"""Tests for SARIF 2.1.0 bug-candidate reports and OSS-CRS libCRS verification flow."""

from __future__ import annotations

import json
import shutil
import sys
import types
from pathlib import Path

from streamguard.sarif import build_sarif_log, make_sarif_result
from streamguard.verifier import run_oss_crs_verification


def test_sarif_structure_and_upstream_validation_if_available() -> None:
    confirmed = make_sarif_result(
        rule_id="SG002",
        level="error",
        defect_class="leak_sanitizer",
        message="Direct leak in createArrayObject",
        file_path="hiredis.c",
        function_name="createArrayObject",
        start_line=177,
        source_revision="v1.0.2",
        discovery_method="streamguard_dynamic_verifier",
        verification_schedule="overflow_cleanup",
        evidence="Direct leak of 64 byte(s)",
        severity="high",
        confirmed=True,
    )
    unconfirmed_ast = make_sarif_result(
        rule_id="SG004",
        level="warning",
        defect_class="ast_early_return_leak",
        message="Potential early-return leak before return",
        file_path="parser.c",
        function_name="parse_chunk",
        start_line=42,
        source_revision="v1.0.2",
        discovery_method="streamguard_tree_sitter_ast_diff",
        verification_schedule="static_diff",
        evidence="Static early return before free",
        severity="medium",
        confirmed=False,
    )
    doc = build_sarif_log([confirmed, unconfirmed_ast])
    assert doc["version"] == "2.1.0"
    results = doc["runs"][0]["results"]
    assert len(results) == 2
    assert results[0]["level"] == "error"
    assert results[0]["properties"]["confirmed"] is True
    assert results[1]["level"] == "warning"
    assert results[1]["properties"]["confirmed"] is False

    # Validate against real upstream libCRS.sarif validator if available
    oss_crs_libcrs = Path(__file__).resolve().parents[2] / "oss-crs" / "libCRS"
    if oss_crs_libcrs.is_dir():
        sys.path.insert(0, str(oss_crs_libcrs))
    try:
        from libCRS.sarif import validate_sarif  # type: ignore
    except ImportError:
        return
    errors = validate_sarif(doc)
    assert errors == [], errors


def test_run_oss_crs_verification_mocked_accept_and_reject(tmp_path: Path, monkeypatch) -> None:
    src_dir = tmp_path / "src_repo"
    src_dir.mkdir()
    orig = "int foo(int x) { return x; }\n"
    (src_dir / "foo.c").write_text(orig, encoding="utf-8")

    # Good patch vs bad patch (syntax error causing apply-patch-build fail or PoV crash)
    good_patch = tmp_path / "good.diff"
    good_patch.write_text(
        "--- a/foo.c\n+++ b/foo.c\n@@ -1 +1 @@\n-int foo(int x) { return x; }\n+int foo(int x) { return x + 1; }\n",
        encoding="utf-8",
    )
    bad_patch = tmp_path / "bad_pov.diff"
    bad_patch.write_text(
        "--- a/foo.c\n+++ b/foo.c\n@@ -1 +1 @@\n-int foo(int x) { return x; }\n+int foo(int x) { return x + 2; }\n",
        encoding="utf-8",
    )
    pov_file = tmp_path / "pov.bin"
    pov_file.write_bytes(b"crash_input")

    submitted: list[tuple[str, Path]] = []

    class FakeDataType:
        PATCH = "patch"
        DIFF = "diff"
        POV = "pov"
        REPORT = "report"
        BUG_CANDIDATE = "bug_candidate"

    class FakeLocalCRSUtils:
        def register_log_dir(self, path: Path) -> None:
            path.mkdir(parents=True, exist_ok=True)

        def download_build_output(self, name: str, dst: Path, rebuild_id: int | None = None) -> None:
            dst.mkdir(parents=True, exist_ok=True)
            if name == "src":
                shutil.copytree(src_dir, dst, dirs_exist_ok=True)
            else:
                (dst / "fuzz_target").write_bytes(b"bin-orig" if rebuild_id is None else f"bin-{rebuild_id}".encode())

        def fetch(self, dtype: str, dst: Path) -> None:
            dst.mkdir(parents=True, exist_ok=True)
            if dtype == FakeDataType.PATCH:
                shutil.copy2(good_patch, dst / good_patch.name)
                shutil.copy2(bad_patch, dst / bad_patch.name)
            elif dtype == FakeDataType.POV:
                shutil.copy2(pov_file, dst / pov_file.name)

        def apply_patch_build(self, patch_path: Path, response_dir: Path, builder_name: str = "default-build") -> int:
            response_dir.mkdir(parents=True, exist_ok=True)
            rid = 101 if "good" in patch_path.name else 102
            (response_dir / "rebuild_id").write_text(str(rid), encoding="utf-8")
            return 0

        def run_pov(self, pov_path: Path, harness: str, response_dir: Path, rebuild_id: str | None = None) -> int:
            response_dir.mkdir(parents=True, exist_ok=True)
            if rebuild_id is None:
                (response_dir / "stderr.log").write_text("AddressSanitizer: heap-buffer-overflow", encoding="utf-8")
                return 1
            if rebuild_id == "101":
                return 0
            (response_dir / "stderr.log").write_text("LeakSanitizer: detected memory leaks", encoding="utf-8")
            return 1

        def apply_patch_test(self, patch_path: Path, response_dir: Path) -> int:
            response_dir.mkdir(parents=True, exist_ok=True)
            return 0

        def submit(self, dtype: str, path: Path) -> None:
            submitted.append((dtype, path))

    fake_base = types.ModuleType("libCRS.base")
    fake_base.DataType = FakeDataType  # type: ignore[attr-defined]
    fake_local = types.ModuleType("libCRS.local")
    fake_local.LocalCRSUtils = FakeLocalCRSUtils  # type: ignore[attr-defined]
    fake_pkg = types.ModuleType("libCRS")
    monkeypatch.setitem(sys.modules, "libCRS", fake_pkg)
    monkeypatch.setitem(sys.modules, "libCRS.base", fake_base)
    monkeypatch.setitem(sys.modules, "libCRS.local", fake_local)
    monkeypatch.setenv("OSS_CRS_TARGET_HARNESS", "fuzz_target")
    monkeypatch.setenv("SANITIZER", "address")

    reports = run_oss_crs_verification(work_dir=tmp_path / "work", builder_name="default-build")
    assert len(reports) == 2
    by_patch = {Path(r.provenance["patch_path"]).name: r for r in reports}
    assert by_patch["good.diff"].verdict == "ACCEPT"
    assert by_patch["bad_pov.diff"].verdict == "REJECT"

    # Only good.diff is submitted as DataType.PATCH; bad_pov.diff emits DataType.BUG_CANDIDATE SARIF
    patch_subs = [p for t, p in submitted if t == "patch"]
    sarif_subs = [p for t, p in submitted if t == "bug_candidate"]
    report_subs = [p for t, p in submitted if t == "report"]
    assert len(patch_subs) == 1 and "good" in patch_subs[0].name
    assert len(sarif_subs) == 1
    sarif_doc = json.loads(sarif_subs[0].read_text(encoding="utf-8"))
    assert sarif_doc["runs"][0]["results"][0]["ruleId"] == "SG002"
    assert len(report_subs) == 2
