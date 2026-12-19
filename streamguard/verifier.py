"""Deterministic 6-stage patch verification engine for incremental C parsers."""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal

from .ast_leak_check import (
    LeakFinding,
    analyze_ast_regression,
    detect_allocation_growth_regression,
    scan_c_source,
)
from .sarif import build_sarif_log, make_sarif_result, write_sarif_file

logger = logging.getLogger("streamguard.verifier")

Verdict = Literal["ACCEPT", "REJECT", "INCONCLUSIVE"]

HARNESS_DIR = Path(__file__).resolve().parent / "c_harness"

SANITIZER_FLAGS: dict[str, list[str]] = {
    "address": ["-fsanitize=address,leak,undefined"],
    "address_noleak": ["-fsanitize=address,undefined"],
    "undefined": ["-fsanitize=undefined"],
    "none": [],
}


@dataclass(frozen=True)
class GateResult:
    """Compatibility summary for single-candidate comparative gate benchmarks."""

    name: str
    naive_pov_accepts: bool
    stage1_ast_new_leaks: int
    stage2_sanitizer_pass: bool
    stage3_diff_equiv_pass: bool
    streamguard_accepts: bool
    elapsed_sec: float
    reason: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass
class VerificationReport:
    """Full provenance-tracked 6-stage verification report."""

    verdict: Verdict
    summary: str
    provenance: dict[str, Any]
    stages: dict[str, Any]
    diagnostics: list[dict[str, Any]] = field(default_factory=list)
    confirmed_defects: list[dict[str, Any]] = field(default_factory=list)
    elapsed_sec: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def check_ast_leak_regression(
    base_c: str, patched_c: str, filename: str = "target.c"
) -> list[LeakFinding]:
    """Return newly introduced early-return leak findings in changed functions."""
    analysis = analyze_ast_regression(base_c, patched_c, filename)
    return analysis["new_regressions"]


def run_cmd(
    cmd: list[str], cwd: Path | None = None, timeout: float | None = 30, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, check=False, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=env)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _dir_tree_digest(root: Path) -> str:
    h = hashlib.sha256()
    if not root.exists():
        return h.hexdigest()
    for path in sorted(root.rglob("*")):
        if ".git" in path.parts or path.is_symlink() or not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        h.update(rel.encode("utf-8"))
        h.update(b"\0")
        h.update(path.read_bytes())
        h.update(b"\0")
    return h.hexdigest()


def _git_rev_or_tree(repo_dir: Path) -> str:
    if (repo_dir / ".git").exists():
        proc = run_cmd(["git", "-C", str(repo_dir), "rev-parse", "HEAD"])
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    return f"tree:{_dir_tree_digest(repo_dir)[:16]}"


def _parse_diff_changed_files(patch_text: str) -> list[str]:
    files: list[str] = []
    for line in patch_text.splitlines():
        if line.startswith("+++ "):
            target = line[4:].strip().split("\t", 1)[0]
            if target == "/dev/null":
                continue
            if target.startswith("b/"):
                target = target[2:]
            if target and target not in files:
                files.append(target)
    return files


def _classify_sanitizer_output(stderr: str) -> str | None:
    if "LeakSanitizer:" in stderr or "detected memory leaks" in stderr or "byte(s) leaked" in stderr:
        return "leak_sanitizer"
    if "AddressSanitizer:" in stderr or "ERROR: AddressSanitizer" in stderr:
        return "address_sanitizer"
    if "UndefinedBehaviorSanitizer:" in stderr or "runtime error:" in stderr:
        return "undefined_behavior"
    return None


_WRAPPER_FRAME_PREFIXES = (
    "__interceptor_",
    "MemcmpInterceptor",
    "__asan_",
    "__lsan_",
    "__ubsan_",
    "__sanitizer_",
    "fuzzer::",
    "__assert_fail",
    "abort",
    "raise",
    "pthread_kill",
    "malloc",
    "calloc",
    "realloc",
)


def _failure_signature(stderr: str, exit_code: int, san_kind: str | None) -> dict[str, Any]:
    """Extract normalized failure signature (sanitizer, top frame, location, leak bytes, exit code)."""
    frame_matches = [
        (m.group(1), m.group(2), int(m.group(3)) if m.group(3) else None)
        for m in re.finditer(
            r"^\s*#\d+\s+0x[0-9a-fA-F]+\s+in\s+([^\s(]+)(?:\s+([^\s:]+):(\d+)(?::\d+)?)?",
            stderr,
            re.MULTILINE,
        )
    ]
    chosen = next(
        (fm for fm in frame_matches if not fm[0].startswith(_WRAPPER_FRAME_PREFIXES)),
        frame_matches[0] if frame_matches else (None, None, None),
    )
    top_frame, top_file, top_line = chosen
    if top_frame is None:
        ub = re.search(r":\d+:\d+:\s+runtime error:\s+([^\n:]+)", stderr)
        if ub:
            top_frame = f"ubsan:{ub.group(1).strip()[:60]}"

    leak_matches = [int(x) for x in re.findall(r"(?:Direct|Indirect)\s+leak\s+of\s+(\d+)\s+byte", stderr)]
    if leak_matches:
        leak_bytes: int | None = sum(leak_matches)
    else:
        summary_m = re.search(r"SUMMARY:\s*AddressSanitizer:\s*(\d+)\s+byte\(s\)\s+leaked", stderr)
        leak_bytes = int(summary_m.group(1)) if summary_m else None

    return {
        "sanitizer": san_kind,
        "top_frame": top_frame,
        "top_frame_file": top_file,
        "top_frame_line": top_line,
        "leak_bytes": leak_bytes,
        "exit_code": exit_code,
    }


def _is_new_or_worse_failure(
    baseline_entry: dict[str, Any] | None,
    patched_entry: dict[str, Any],
) -> tuple[bool, str]:
    """Compare a failed patched check against its unpatched baseline counterpart."""
    if baseline_entry is None or baseline_entry.get("status") == "pass":
        return True, "new_failure_passed_on_baseline"
    b_sig = baseline_entry.get("signature") or {}
    p_sig = patched_entry.get("signature") or {}
    if p_sig.get("sanitizer") != b_sig.get("sanitizer"):
        return True, f"different_sanitizer({b_sig.get('sanitizer')}->{p_sig.get('sanitizer')})"
    if p_sig.get("top_frame") != b_sig.get("top_frame"):
        return True, f"different_top_frame({b_sig.get('top_frame')}->{p_sig.get('top_frame')})"
    b_leak = b_sig.get("leak_bytes")
    p_leak = p_sig.get("leak_bytes")
    if p_leak is not None and (b_leak is None or p_leak > b_leak):
        return True, f"larger_leak({b_leak}->{p_leak})"
    if (
        p_sig.get("sanitizer") is None
        and p_sig.get("top_frame") is None
        and p_sig.get("exit_code") != b_sig.get("exit_code")
    ):
        return True, f"different_exit_code({b_sig.get('exit_code')}->{p_sig.get('exit_code')})"
    return False, "identical_preexisting_failure"


def _resolve_patch_source_root(base_src: Path, changed_files: list[str]) -> Path:
    """Resolve the repository root inside an OSS-CRS downloaded /src bundle."""
    if not changed_files or not base_src.is_dir():
        return base_src
    first = changed_files[0]
    if (base_src / first).exists():
        return base_src
    repo_env = os.environ.get("OSS_CRS_REPO_PATH", "")
    if repo_env:
        cand = base_src / Path(repo_env).name
        if cand.is_dir() and (cand / first).exists():
            return cand
    for child in sorted(base_src.iterdir()):
        if child.is_dir() and not child.is_symlink() and (child / first).exists():
            return child
    return base_src


def _apply_patch_isolated(base_src: Path, patch_path: Path, work_src: Path) -> dict[str, Any]:
    """Stage A: Validate diff format, isolate base source, and apply patch cleanly."""
    if not base_src.is_dir():
        return {"status": "error", "reason": f"base_source_missing: {base_src}", "changed_files": []}
    if not patch_path.is_file():
        return {"status": "reject", "reason": f"patch_missing: {patch_path}", "changed_files": []}

    patch_bytes = patch_path.read_bytes()
    patch_text = patch_bytes.decode("utf-8", errors="replace")
    if not patch_bytes.strip() or ("@@" not in patch_text and "diff " not in patch_text and "--- " not in patch_text):
        return {
            "status": "reject",
            "reason": "invalid_or_empty_patch",
            "patch_sha256": _sha256_bytes(patch_bytes),
            "changed_files": [],
        }

    changed_files = _parse_diff_changed_files(patch_text)
    if not changed_files:
        return {
            "status": "reject",
            "reason": "patch_has_no_target_files",
            "patch_sha256": _sha256_bytes(patch_bytes),
            "changed_files": [],
        }

    src_root = _resolve_patch_source_root(base_src, changed_files)
    shutil.copytree(
        src_root,
        work_src,
        dirs_exist_ok=True,
        symlinks=True,
        ignore_dangling_symlinks=True,
        ignore=shutil.ignore_patterns(".git", "fuzztest", "bazel-*"),
    )
    base_digest = _dir_tree_digest(work_src)

    # Try git apply strictly first, then -C1, then patch -p1, matching oss-crs builder behavior.
    attempts = [
        ["git", "apply", "--whitespace=nowarn", str(patch_path.resolve())],
        ["git", "apply", "--whitespace=nowarn", "-C1", str(patch_path.resolve())],
        ["patch", "-p1", "--forward", "--batch", "--fuzz=2", "-i", str(patch_path.resolve())],
    ]
    applied = False
    errors: list[str] = []
    for cmd in attempts:
        try:
            proc = run_cmd(cmd, cwd=work_src, timeout=30)
        except FileNotFoundError:
            continue
        if proc.returncode == 0:
            applied = True
            break
        err = (proc.stderr or proc.stdout).strip()[-400:]
        errors.append(f"{cmd[0]}: {err}")

    if not applied:
        return {
            "status": "reject",
            "reason": "patch_apply_failed",
            "detail": "; ".join(errors),
            "patch_sha256": _sha256_bytes(patch_bytes),
            "changed_files": changed_files,
        }

    patched_digest = _dir_tree_digest(work_src)
    if patched_digest == base_digest:
        return {
            "status": "reject",
            "reason": "noop_patch_no_source_changes",
            "patch_sha256": _sha256_bytes(patch_bytes),
            "changed_files": changed_files,
        }

    return {
        "status": "pass",
        "reason": "ok",
        "patch_sha256": _sha256_bytes(patch_bytes),
        "base_tree_sha256": base_digest[:16],
        "patched_tree_sha256": patched_digest[:16],
        "changed_files": changed_files,
    }


def _run_ast_stage(base_src: Path, work_src: Path, changed_files: list[str]) -> dict[str, Any]:
    """Stage B: Static AST diff regression check scoped to modified C files."""
    c_files = [f for f in changed_files if f.endswith(".c")]
    changed_functions: list[str] = []
    new_regressions: list[dict[str, Any]] = []
    preexisting: list[dict[str, Any]] = []
    allocation_growth: list[dict[str, Any]] = []

    for rel in c_files:
        src_root = _resolve_patch_source_root(base_src, [rel])
        base_f = src_root / rel
        patched_f = work_src / rel
        if not patched_f.is_file():
            continue
        base_text = base_f.read_text(encoding="utf-8", errors="replace") if base_f.is_file() else ""
        patched_text = patched_f.read_text(encoding="utf-8", errors="replace")
        res = analyze_ast_regression(base_text, patched_text, rel)
        changed_functions.extend(f"{rel}:{fn}" for fn in res["changed_functions"])  # type: ignore[arg-type]
        new_regressions.extend(f.to_dict() for f in res["new_regressions"])
        preexisting.extend(f.to_dict() for f in res["preexisting"])
        allocation_growth.extend(detect_allocation_growth_regression(base_text, patched_text, rel))

    return {
        "status": "warn" if (new_regressions or allocation_growth) else "pass",
        "c_files_checked": c_files,
        "changed_functions": changed_functions,
        "new_regressions": new_regressions,
        "allocation_growth": allocation_growth,
        "preexisting_count": len(preexisting),
    }


def detect_target_kind(src_dir: Path) -> str | None:
    """Detect supported C streaming parser codebase inside src_dir."""
    if (src_dir / "expat" / "lib" / "xmlparse.c").is_file() or (src_dir / "lib" / "xmlparse.c").is_file():
        return "libexpat"
    if (src_dir / "hiredis.c").is_file() and (src_dir / "read.c").is_file():
        return "hiredis"
    if (src_dir / "lib" / "nghttp2_session.c").is_file():
        return "nghttp2"
    if (src_dir / "picohttpparser.c").is_file():
        return "picohttpparser"
    return None


def _build_target_harness(
    *,
    target_kind: str,
    src_dir: Path,
    out_dir: Path,
    sanitizer: str = "address",
    extra_compile_args: list[str] | None = None,
    timeout: int = 120,
) -> tuple[Path | None, dict[str, Any]]:
    """Compile target-linked verification binary in an isolated build directory."""
    out_dir.mkdir(parents=True, exist_ok=True)
    bin_path = out_dir / f"sg_verify_{target_kind}"
    san_flags = SANITIZER_FLAGS.get(sanitizer, SANITIZER_FLAGS["address"])
    base_cflags = ["-O1", "-g", "-fno-omit-frame-pointer", f"-I{HARNESS_DIR}", *san_flags, *(extra_compile_args or [])]

    try:
        if target_kind == "libexpat":
            expat_root = src_dir / "expat" if (src_dir / "expat" / "lib" / "xmlparse.c").is_file() else src_dir
            lib_dir = expat_root / "lib"
            cfg_h = out_dir / "expat_config.h"
            if not (out_dir / "expat_config.h").exists():
                for cand in (expat_root / "expat_config.h", src_dir / "expat_config.h", lib_dir / "expat_config.h"):
                    if cand.is_file():
                        shutil.copy2(cand, cfg_h)
                        break
                if not cfg_h.exists():
                    cfg_h.write_text(
                        "#define BYTEORDER 1234\n"
                        "#define HAVE_GETRANDOM 1\n"
                        "#define HAVE_MEMMOVE 1\n"
                        "#define HAVE_STDINT_H 1\n"
                        "#define HAVE_STDLIB_H 1\n"
                        "#define HAVE_STRING_H 1\n"
                        "#define HAVE_SYS_TYPES_H 1\n"
                        "#define PACKAGE_VERSION \"2.4.x\"\n"
                        "#define XML_CONTEXT_BYTES 1024\n"
                        "#define XML_DEV_URANDOM 1\n"
                        "#define XML_DTD 1\n"
                        "#define XML_NS 1\n"
                        "#define XML_GE 1\n",
                        encoding="utf-8",
                    )
            sources = [
                str(HARNESS_DIR / "verify_expat.c"),
                str(lib_dir / "xmlparse.c"),
                str(lib_dir / "xmltok.c"),
                str(lib_dir / "xmlrole.c"),
            ]
            # Expat >= 2.6 keeps SIPHASH/entitiy helpers in xmlparse.c, optional xmltok_impl included by xmltok.c
            cmd = [
                "clang",
                *base_cflags,
                "-DHAVE_EXPAT_CONFIG_H",
                f"-I{out_dir}",
                f"-I{lib_dir}",
                *sources,
                "-o",
                str(bin_path),
            ]
        elif target_kind == "hiredis":
            sources = [
                str(HARNESS_DIR / "verify_hiredis.c"),
                *[str(src_dir / f) for f in ("hiredis.c", "read.c", "alloc.c", "sds.c", "net.c", "async.c") if (src_dir / f).is_file()],
            ]
            cmd = ["clang", *base_cflags, f"-I{src_dir}", *sources, "-o", str(bin_path)]
        elif target_kind == "picohttpparser":
            cmd = [
                "clang",
                *base_cflags,
                f"-I{src_dir}",
                str(HARNESS_DIR / "verify_picohttpparser.c"),
                str(src_dir / "picohttpparser.c"),
                "-o",
                str(bin_path),
            ]
        elif target_kind == "nghttp2":
            lib_dir = src_dir / "lib"
            inc_dir = lib_dir / "includes"
            # Generate minimal nghttp2ver.h if building raw source tree without CMake configure
            ver_out = out_dir / "includes" / "nghttp2"
            ver_out.mkdir(parents=True, exist_ok=True)
            ver_h = ver_out / "nghttp2ver.h"
            if not ver_h.exists():
                cand_ver = inc_dir / "nghttp2" / "nghttp2ver.h"
                if cand_ver.is_file():
                    shutil.copy2(cand_ver, ver_h)
                else:
                    ver_in = inc_dir / "nghttp2" / "nghttp2ver.h.in"
                    txt = ver_in.read_text(encoding="utf-8", errors="replace") if ver_in.is_file() else ""
                    txt = txt.replace("@PACKAGE_VERSION@", "1.54.0").replace("@PACKAGE_VERSION_NUM@", "0x013600")
                    ver_h.write_text(txt, encoding="utf-8")
            sources = [str(HARNESS_DIR / "verify_nghttp2.c"), *[str(p) for p in sorted(lib_dir.glob("*.c"))]]
            cmd = [
                "clang",
                *base_cflags,
                "-DHAVE_ARPA_INET_H=1",
                "-DHAVE_NETINET_IN_H=1",
                "-DHAVE_STDINT_H=1",
                f"-I{out_dir / 'includes'}",
                f"-I{inc_dir}",
                f"-I{lib_dir}",
                *sources,
                "-o",
                str(bin_path),
            ]
        else:
            return None, {"status": "inconclusive", "reason": f"unsupported_target_kind: {target_kind}"}

        cc = run_cmd(cmd, cwd=out_dir, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None, {"status": "inconclusive", "reason": "compile_timeout"}
    except FileNotFoundError as exc:
        return None, {"status": "inconclusive", "reason": f"compiler_missing: {exc}"}

    if cc.returncode != 0:
        return None, {
            "status": "reject",
            "reason": "build_failed",
            "stderr_tail": cc.stderr[-2000:],
        }
    return bin_path, {"status": "pass", "binary": str(bin_path), "binary_sha256": _sha256_bytes(bin_path.read_bytes())}


_DEFAULT_EMBEDDED_TARGET_SCHEDULES: dict[str, set[str]] = {
    "libexpat": {"chunked_default_boundary"},
    "hiredis": {"overflow_cleanup"},
}


def _schedule_role(
    sched_name: str,
    *,
    has_povs: bool,
    target_bug_set: set[str] | None,
    detected: str | None,
) -> Literal["target", "secondary"]:
    """Classify a schedule as a mandatory target-bug check or a secondary baseline-relative check."""
    if sched_name.startswith(("pov_", "pov_all_", "chunked_pov_")):
        return "target"
    if target_bug_set is not None and sched_name in target_bug_set:
        return "target"
    if target_bug_set is None and not has_povs and sched_name in _DEFAULT_EMBEDDED_TARGET_SCHEDULES.get(detected or "", ()):
        return "target"
    return "secondary"


def _default_schedules_for_target(target_kind: str, pov_files: list[Path]) -> list[tuple[str, list[str], str]]:
    """Return list of (stage_name, argv, defect_class) for a supported target."""
    if target_kind == "libexpat":
        runs: list[tuple[str, list[str], str]] = [
            ("normal_xml", ["normal"], "functional"),
            ("chunked_default_boundary", ["chunked_pov"], "chunk_boundary_crash"),
            ("abort_half_and_reset", ["abort_half"], "cleanup_leak"),
            ("differential_equivalence", ["diff"], "semantic_over_reject"),
        ]
        for idx, pov in enumerate(pov_files):
            runs.insert(idx, (f"pov_{pov.name}", ["pov", str(pov)], "pov_reproduction"))
            runs.append((f"pov_all_{pov.name}", ["pov_all", str(pov)], "chunk_boundary_crash"))
            runs.append((f"chunked_pov_{pov.name}", ["chunked_pov", str(pov)], "chunk_boundary_crash"))
        return runs
    if target_kind == "hiredis":
        runs = [
            ("normal_resp", ["normal"], "functional"),
            ("overflow_cleanup", ["overflow_leak"], "cleanup_leak"),
            ("abort_half_and_reset", ["abort_half"], "cleanup_leak"),
            ("differential_equivalence", ["diff"], "semantic_over_reject"),
        ]
        for idx, pov in enumerate(pov_files):
            runs.insert(idx, (f"pov_{pov.name}", ["pov", str(pov)], "pov_reproduction"))
            runs.append((f"pov_all_{pov.name}", ["pov_all", str(pov)], "chunk_boundary_crash"))
        return runs
    if target_kind == "nghttp2":
        return [
            ("abort_half_and_reset", ["abort_half"], "cleanup_leak"),
            ("differential_equivalence", ["diff"], "semantic_over_reject"),
        ]
    if target_kind == "picohttpparser":
        return [
            ("oneshot_valid", ["oneshot_valid"], "functional"),
            ("chunked_bad_reject", ["chunked_bad"], "cleanup_leak"),
            ("abort_half", ["abort_half"], "cleanup_leak"),
            ("differential_equivalence", ["diff"], "semantic_over_reject"),
        ]
    return []


def _build_harness_binary(
    *,
    harness_c: Path | None,
    detected: str | None,
    src_dir: Path,
    out_dir: Path,
    sanitizer: str,
    extra_compile_args: list[str] | None,
) -> tuple[Path | None, dict[str, Any]]:
    """Build either a custom C harness or a target-linked verification binary."""
    if harness_c is not None:
        bin_path = out_dir / "custom_harness"
        out_dir.mkdir(parents=True, exist_ok=True)
        san_flags = SANITIZER_FLAGS.get(sanitizer, SANITIZER_FLAGS["address"])
        try:
            cc = run_cmd(
                [
                    "clang",
                    "-O1",
                    "-g",
                    "-fno-omit-frame-pointer",
                    *san_flags,
                    f"-I{HARNESS_DIR}",
                    f"-I{src_dir}",
                    str(harness_c),
                    *(extra_compile_args or []),
                    "-o",
                    str(bin_path),
                ],
                cwd=out_dir,
                timeout=120,
            )
        except subprocess.TimeoutExpired:
            return None, {"status": "inconclusive", "reason": "compile_timeout"}
        except FileNotFoundError as exc:
            return None, {"status": "inconclusive", "reason": f"compiler_missing: {exc}"}
        if cc.returncode != 0:
            return None, {"status": "reject", "reason": "build_failed", "stderr_tail": cc.stderr[-2000:]}
        return bin_path, {"status": "pass", "binary": str(bin_path), "binary_sha256": _sha256_bytes(bin_path.read_bytes())}

    assert detected is not None
    return _build_target_harness(
        target_kind=detected,
        src_dir=src_dir,
        out_dir=out_dir,
        sanitizer=sanitizer,
        extra_compile_args=extra_compile_args,
    )


def _execute_schedule_runs(
    bin_path: Path,
    cwd: Path,
    schedule_runs: list[tuple[str, list[str], str]],
    timeout_sec: float,
    env: dict[str, str] | None = None,
) -> tuple[list[dict[str, Any]], bool]:
    """Execute dynamic schedules against a compiled harness binary."""
    runs: list[dict[str, Any]] = []
    for sched_name, argv, defect_class in schedule_runs:
        try:
            proc = run_cmd([str(bin_path), *argv], cwd=cwd, timeout=timeout_sec, env=env)
        except subprocess.TimeoutExpired:
            runs.append({"schedule": sched_name, "argv": argv, "defect_class": defect_class, "status": "timeout", "exit_code": 124})
            return runs, True

        san_kind = _classify_sanitizer_output(proc.stderr)
        failed = proc.returncode != 0 or san_kind is not None
        entry: dict[str, Any] = {
            "schedule": sched_name,
            "argv": argv,
            "defect_class": defect_class,
            "exit_code": proc.returncode,
            "sanitizer": san_kind,
            "status": "fail" if failed else "pass",
            "stderr_tail": proc.stderr[-1500:] if proc.stderr else "",
        }
        if failed:
            entry["signature"] = _failure_signature(proc.stderr, proc.returncode, san_kind)
        runs.append(entry)
    return runs, False


def verify_patch_local(
    *,
    base_src: Path,
    patch_path: Path,
    target_kind: str | None = None,
    pov_paths: list[Path] | None = None,
    harness_c: Path | None = None,
    extra_compile_args: list[str] | None = None,
    sanitizer: str = "address",
    strict_ast_reject: bool = False,
    timeout_sec: float = 30.0,
    schedules: list[tuple[str, list[str], str]] | None = None,
    target_bug_schedules: list[str] | set[str] | None = None,
    asan_options: str | None = None,
    valid_inputs: list[Path] | None = None,
) -> VerificationReport:
    """Execute the full 6-stage verification pipeline against an isolated source tree."""
    t0 = time.monotonic()
    pov_list = [Path(p) for p in (pov_paths or []) if Path(p).is_file()]
    valid_list = [Path(p) for p in (valid_inputs or []) if Path(p).is_file()]
    detected = target_kind or detect_target_kind(base_src)
    base_rev = _git_rev_or_tree(base_src) if base_src.exists() else "missing"

    provenance: dict[str, Any] = {
        "mode": "local_isolated",
        "base_src": str(base_src),
        "base_revision": base_rev,
        "patch_path": str(patch_path),
        "patch_sha256": _sha256_bytes(patch_path.read_bytes()) if patch_path.is_file() else None,
        "target_kind": detected,
        "sanitizer": sanitizer,
        "harness": str(harness_c) if harness_c else (f"verify_{detected}.c" if detected else None),
        "valid_inputs": [str(p) for p in valid_list],
    }

    with tempfile.TemporaryDirectory(prefix="sg_verify_") as td:
        tmp = Path(td)
        work_src = tmp / "patched_src"
        build_dir = tmp / "build"

        # Stage A: Validate & apply patch on isolated copy
        stage_a = _apply_patch_isolated(base_src, patch_path, work_src)
        if stage_a["status"] != "pass":
            verdict: Verdict = "INCONCLUSIVE" if stage_a["status"] == "error" else "REJECT"
            return VerificationReport(
                verdict=verdict,
                summary=f"Stage A failed: {stage_a['reason']}",
                provenance=provenance,
                stages={"stage_a_patch": stage_a},
                confirmed_defects=[
                    {
                        "rule_id": "SG005",
                        "defect_class": stage_a["reason"],
                        "file": stage_a["changed_files"][0] if stage_a["changed_files"] else str(patch_path.name),
                        "function": "",
                        "line": 1,
                        "message": f"Patch failed Stage A: {stage_a.get('detail') or stage_a['reason']}",
                    }
                ]
                if verdict == "REJECT"
                else [],
                elapsed_sec=round(time.monotonic() - t0, 3),
            )
        provenance["patched_tree_sha256"] = stage_a["patched_tree_sha256"]

        base_root = _resolve_patch_source_root(base_src, stage_a["changed_files"])
        # Stage B: Static AST regression on changed C files
        stage_b = _run_ast_stage(base_root, work_src, stage_a["changed_files"])
        diagnostics: list[dict[str, Any]] = []
        for reg in stage_b["new_regressions"]:
            diagnostics.append(
                {
                    "rule_id": "SG004",
                    "defect_class": "ast_early_return_leak",
                    "file": reg["file"],
                    "function": reg["function"],
                    "line": reg["line"],
                    "status": reg["status"],
                    "confirmed": False,
                    "message": reg["reason"],
                }
            )
        for g in stage_b.get("allocation_growth", []):
            diagnostics.append(
                {
                    "rule_id": "SG007",
                    "defect_class": "allocation_size_expansion",
                    "file": g["file"],
                    "function": g["function"],
                    "line": g["line"],
                    "status": "warning",
                    "confirmed": False,
                    "message": g["message"],
                }
            )

        if detected is None and harness_c is None:
            return VerificationReport(
                verdict="INCONCLUSIVE",
                summary="Stage C/D/E skipped: unsupported target codebase and no custom harness provided",
                provenance=provenance,
                stages={"stage_a_patch": stage_a, "stage_b_ast": stage_b},
                diagnostics=diagnostics,
                elapsed_sec=round(time.monotonic() - t0, 3),
            )

        # Compile & run baseline unpatched source first, then patched source
        base_build_dir = tmp / "baseline_build"
        base_bin_opt, base_build_stage = _build_harness_binary(
            harness_c=harness_c,
            detected=detected,
            src_dir=base_root,
            out_dir=base_build_dir,
            sanitizer=sanitizer,
            extra_compile_args=extra_compile_args,
        )
        if base_bin_opt is None:
            return VerificationReport(
                verdict="INCONCLUSIVE",
                summary=f"Baseline build failed: {base_build_stage['reason']}",
                provenance=provenance,
                stages={"stage_a_patch": stage_a, "stage_b_ast": stage_b, "stage_c_baseline": {"build": base_build_stage}},
                diagnostics=diagnostics,
                elapsed_sec=round(time.monotonic() - t0, 3),
            )

        provenance["baseline_binary_sha256"] = base_build_stage["binary_sha256"]
        schedule_runs = schedules
        if schedule_runs is None:
            schedule_runs = _default_schedules_for_target(detected or "", pov_list)
            if not schedule_runs and harness_c is not None:
                custom_runs: list[tuple[str, list[str], str]] = [
                    (f"pov_{p.name}", [str(p)], "pov_reproduction") for p in pov_list
                ] + [
                    (f"valid_{vp.name}", [str(vp)], "functional") for vp in valid_list
                ]
                schedule_runs = custom_runs or [("custom_default", [], "functional")]
        if not schedule_runs:
            return VerificationReport(
                verdict="INCONCLUSIVE",
                summary="No verification schedules configured for custom harness",
                provenance=provenance,
                stages={"stage_a_patch": stage_a, "stage_b_ast": stage_b, "stage_c_baseline": {"build": base_build_stage}},
                diagnostics=diagnostics,
                elapsed_sec=round(time.monotonic() - t0, 3),
            )

        target_bug_set = set(target_bug_schedules) if target_bug_schedules is not None else None
        role_by_sched = {
            s[0]: _schedule_role(
                s[0],
                has_povs=bool(pov_list),
                target_bug_set=target_bug_set,
                detected=detected,
            )
            for s in schedule_runs
        }

        effective_asan = asan_options
        if effective_asan is None and stage_b.get("allocation_growth"):
            effective_asan = "max_allocation_size_mb=64:allocator_may_return_null=0"
        run_env: dict[str, str] | None = None
        if effective_asan:
            run_env = dict(os.environ)
            prev_asan = run_env.get("ASAN_OPTIONS", "").strip(":")
            run_env["ASAN_OPTIONS"] = f"{prev_asan}:{effective_asan}" if prev_asan else effective_asan
            provenance["asan_options"] = run_env["ASAN_OPTIONS"]

        provenance["schedules"] = [s[0] for s in schedule_runs]
        base_runs, base_timeout = _execute_schedule_runs(base_bin_opt, base_build_dir, schedule_runs, timeout_sec, env=run_env)
        for r in base_runs:
            r["role"] = role_by_sched.get(r["schedule"], "secondary")
        baseline_stage = {"build": base_build_stage, "runs": base_runs}
        if base_timeout:
            return VerificationReport(
                verdict="INCONCLUSIVE",
                summary="Baseline dynamic schedule timed out; refusing to accept incomplete verification",
                provenance=provenance,
                stages={
                    "stage_a_patch": stage_a,
                    "stage_b_ast": stage_b,
                    "stage_c_baseline": baseline_stage,
                    "stage_c_sanitizer": {"runs": base_runs},
                },
                diagnostics=diagnostics,
                elapsed_sec=round(time.monotonic() - t0, 3),
            )

        # Compile patched target harness cleanly in isolated dir
        bin_path_opt, build_stage = _build_harness_binary(
            harness_c=harness_c,
            detected=detected,
            src_dir=work_src,
            out_dir=build_dir,
            sanitizer=sanitizer,
            extra_compile_args=extra_compile_args,
        )
        if bin_path_opt is None:
            v: Verdict = "REJECT" if build_stage["status"] == "reject" else "INCONCLUSIVE"
            return VerificationReport(
                verdict=v,
                summary=f"Patched build failed: {build_stage['reason']}",
                provenance=provenance,
                stages={"stage_a_patch": stage_a, "stage_b_ast": stage_b, "stage_c_baseline": baseline_stage, "stage_c_build": build_stage},
                diagnostics=diagnostics,
                confirmed_defects=[
                    {
                        "rule_id": "SG005",
                        "defect_class": "build_failed",
                        "file": stage_a["changed_files"][0],
                        "function": "",
                        "line": 1,
                        "message": build_stage.get("stderr_tail", "Compilation failed"),
                    }
                ]
                if v == "REJECT"
                else [],
                elapsed_sec=round(time.monotonic() - t0, 3),
            )

        provenance["rebuilt_binary_sha256"] = build_stage["binary_sha256"]
        pat_runs, had_timeout = _execute_schedule_runs(bin_path_opt, build_dir, schedule_runs, timeout_sec, env=run_env)
        base_by_sched = {r["schedule"]: r for r in base_runs}

        c_results: list[dict[str, Any]] = []
        d_results: list[dict[str, Any]] = []
        e_results: list[dict[str, Any]] = []
        confirmed: list[dict[str, Any]] = []
        comparison_rows: list[dict[str, Any]] = []
        changed_fn_names = {
            item.split(":", 1)[1] if ":" in item else item
            for item in stage_b.get("changed_functions", [])
        }

        for entry in pat_runs:
            sched_name = entry["schedule"]
            defect_class = entry["defect_class"]
            role = role_by_sched.get(sched_name, "secondary")
            entry["role"] = role
            base_entry = base_by_sched.get(sched_name)
            comp_row: dict[str, Any] = {
                "schedule": sched_name,
                "role": role,
                "baseline_status": base_entry.get("status") if base_entry else None,
                "patched_status": entry.get("status"),
                "baseline_signature": base_entry.get("signature") if base_entry else None,
                "patched_signature": entry.get("signature"),
            }
            if entry["status"] == "fail":
                if role == "target":
                    is_worse = True
                    _, raw_reason = _is_new_or_worse_failure(base_entry, entry)
                    comp_reason = "target_bug_check_failed" if raw_reason == "identical_preexisting_failure" else raw_reason
                else:
                    is_worse, comp_reason = _is_new_or_worse_failure(base_entry, entry)
                comp_row["comparison"] = comp_reason
                entry["baseline_comparison"] = comp_reason
                san_kind = entry.get("sanitizer")
                p_sig = entry.get("signature") or {}
                b_sig = (base_entry.get("signature") if base_entry else None) or {}
                top_frame = p_sig.get("top_frame")
                top_file = p_sig.get("top_frame_file") or stage_a["changed_files"][0]
                top_line = int(p_sig.get("top_frame_line") or 1)
                frame_unmapped = (
                    not top_frame
                    or str(top_frame).startswith("ubsan:")
                    or "<unknown" in str(top_frame)
                )
                if is_worse:
                    if san_kind == "leak_sanitizer":
                        rule_id = "SG002"
                    elif defect_class == "semantic_over_reject":
                        rule_id = "SG003"
                    else:
                        rule_id = "SG001"
                    confirmed.append(
                        {
                            "rule_id": rule_id,
                            "defect_class": san_kind or defect_class,
                            "schedule": sched_name,
                            "file": top_file,
                            "function": top_frame or (stage_b["changed_functions"][0] if stage_b["changed_functions"] else ""),
                            "line": top_line,
                            "message": f"Schedule '{sched_name}' failed ({comp_reason}, exit={entry['exit_code']}, sanitizer={san_kind}): {entry['stderr_tail'][-400:].strip()}",
                            "pov_path": entry["argv"][1] if len(entry["argv"]) > 1 and Path(entry["argv"][1]).is_file() else None,
                            "baseline_signature": b_sig,
                            "patched_signature": p_sig,
                        }
                    )
                elif not frame_unmapped and top_frame in changed_fn_names:
                    comp_row["frame_mapping"] = "modified_function"
                    comp_row["comparison"] = "incomplete_cleanup_in_modified_function"
                    entry["frame_mapping"] = "modified_function"
                    entry["baseline_comparison"] = "incomplete_cleanup_in_modified_function"
                    confirmed.append(
                        {
                            "rule_id": "SG008",
                            "defect_class": "incomplete_cleanup_in_modified_function",
                            "schedule": sched_name,
                            "file": top_file,
                            "function": top_frame,
                            "line": top_line,
                            "message": (
                                f"Incomplete cleanup in modified function '{top_frame}' ({top_file}:{top_line}) "
                                f"on '{sched_name}' (baseline={b_sig}, patched={p_sig})"
                            ),
                            "pov_path": entry["argv"][1] if len(entry["argv"]) > 1 and Path(entry["argv"][1]).is_file() else None,
                            "baseline_signature": b_sig,
                            "patched_signature": p_sig,
                        }
                    )
                else:
                    mapping = "unmapped" if frame_unmapped else "unrelated_function"
                    comp_row["frame_mapping"] = mapping
                    entry["frame_mapping"] = mapping
                    diagnostics.append(
                        {
                            "rule_id": "SG006",
                            "defect_class": "preexisting_baseline_failure",
                            "schedule": sched_name,
                            "file": top_file,
                            "function": top_frame or "",
                            "line": top_line,
                            "status": "preexisting",
                            "frame_mapping": mapping,
                            "confirmed": False,
                            "message": f"Pre-existing failure on '{sched_name}' matches unpatched baseline ({comp_reason}, frame_mapping={mapping}, exit={entry['exit_code']}, sanitizer={san_kind})",
                        }
                    )
            else:
                comp_row["comparison"] = "pass"
            comp_row["baseline_fixed"] = bool(
                base_entry is not None
                and base_entry.get("status") == "fail"
                and entry.get("status") == "pass"
            )
            comparison_rows.append(comp_row)

            if defect_class == "semantic_over_reject":
                e_results.append(entry)
            elif defect_class in ("chunk_boundary_crash", "cleanup_leak"):
                d_results.append(entry)
                c_results.append(entry)
            else:
                c_results.append(entry)
                if sched_name.startswith("valid_"):
                    e_results.append(
                        {
                            "schedule": f"diff_{sched_name}",
                            "role": role,
                            "baseline_exit": base_entry.get("exit_code") if base_entry else None,
                            "patched_exit": entry.get("exit_code"),
                            "status": "fail"
                            if (base_entry is not None and base_entry.get("status") == "pass" and entry.get("status") == "fail")
                            else "pass",
                        }
                    )

        provenance["baseline_vs_patched"] = comparison_rows

        # Upgrade any matching static AST regression to confirmed if dynamic LSan failed!
        if any(d.get("defect_class") == "leak_sanitizer" for d in confirmed):
            for diag in diagnostics:
                if diag.get("rule_id") == "SG004":
                    diag["confirmed"] = True
                    diag["status"] = "confirmed_leak"

        if had_timeout:
            verdict = "INCONCLUSIVE"
            summary = "Dynamic schedule timed out; refusing to accept incomplete verification"
        elif confirmed:
            verdict = "REJECT"
            summary = f"Rejected on {confirmed[0]['schedule']} ({confirmed[0]['defect_class']})"
        elif strict_ast_reject and any(d.get("rule_id") == "SG004" for d in diagnostics):
            first_ast = next(d for d in diagnostics if d.get("rule_id") == "SG004")
            verdict = "REJECT"
            summary = f"Rejected on strict AST cleanup regression ({first_ast['file']}:{first_ast['line']})"
        else:
            verdict = "ACCEPT"
            pre_cnt = sum(1 for d in diagnostics if d.get("rule_id") == "SG006")
            ast_cnt = sum(1 for d in diagnostics if d.get("rule_id") == "SG004")
            sg7_cnt = sum(1 for d in diagnostics if d.get("rule_id") == "SG007")
            notes: list[str] = []
            if pre_cnt:
                notes.append(f"{pre_cnt} SG006 pre-existing warnings")
            if ast_cnt:
                notes.append(f"{ast_cnt} unconfirmed AST warnings")
            if sg7_cnt:
                notes.append(f"{sg7_cnt} SG007 allocation-growth warnings")
            summary = f"Accepted across {len(c_results)} sanitizer/incremental/differential schedules" + (
                f" ({', '.join(notes)})" if notes else ""
            )

        return VerificationReport(
            verdict=verdict,
            summary=summary,
            provenance=provenance,
            stages={
                "stage_a_patch": stage_a,
                "stage_b_ast": stage_b,
                "stage_c_baseline": baseline_stage,
                "stage_c_build": build_stage,
                "stage_c_sanitizer": {"runs": c_results},
                "stage_d_incremental": {"runs": d_results},
                "stage_e_differential": {"runs": e_results},
                "stage_f_verdict": {"verdict": verdict, "summary": summary},
            },
            diagnostics=diagnostics,
            confirmed_defects=confirmed,
            elapsed_sec=round(time.monotonic() - t0, 3),
        )


def evaluate_c_candidate(
    *,
    name: str,
    harness_c: Path,
    base_c_text: str,
    patched_c_text: str,
    compile_args: list[str],
    work_dir: Path,
    naive_pov_args: list[str],
    streamguard_args_list: list[list[str]],
    diff_args: list[str] | None = None,
) -> GateResult:
    """Compile a candidate C harness with ASan+LSan+UBSan and compare naive vs StreamGuard gates."""
    t0 = time.monotonic()
    work_dir.mkdir(parents=True, exist_ok=True)
    bin_path = work_dir / f"{name}_bin"

    new_leaks = check_ast_leak_regression(base_c_text, patched_c_text, harness_c.name)

    cc = run_cmd(
        [
            "clang",
            str(harness_c),
            *compile_args,
            "-fsanitize=address,leak,undefined",
            "-fno-omit-frame-pointer",
            "-g",
            "-O1",
            "-o",
            str(bin_path),
        ]
    )
    if cc.returncode != 0:
        return GateResult(
            name=name,
            naive_pov_accepts=False,
            stage1_ast_new_leaks=len(new_leaks),
            stage2_sanitizer_pass=False,
            stage3_diff_equiv_pass=False,
            streamguard_accepts=False,
            elapsed_sec=round(time.monotonic() - t0, 3),
            reason=f"compile_error: {cc.stderr.splitlines()[-1] if cc.stderr else 'unknown'}",
        )

    naive_run = run_cmd([str(bin_path), *naive_pov_args])
    naive_ok = naive_run.returncode == 0

    san_ok = True
    san_reason = "ok"
    for args in streamguard_args_list:
        r = run_cmd([str(bin_path), *args])
        if r.returncode != 0:
            san_ok = False
            san_reason = f"sanitizer_fail({' '.join(args)}): rc={r.returncode}"
            break

    diff_ok = True
    if san_ok and diff_args is not None:
        r = run_cmd([str(bin_path), *diff_args])
        if r.returncode != 0:
            diff_ok = False
            san_reason = f"diff_equiv_fail({' '.join(diff_args)})"

    if new_leaks and san_reason == "ok":
        san_reason = f"ast_new_early_return_leak({new_leaks[0].function}:{new_leaks[0].line} {new_leaks[0].variable})"

    accepted = (len(new_leaks) == 0) and san_ok and diff_ok
    return GateResult(
        name=name,
        naive_pov_accepts=naive_ok,
        stage1_ast_new_leaks=len(new_leaks),
        stage2_sanitizer_pass=san_ok,
        stage3_diff_equiv_pass=diff_ok,
        streamguard_accepts=accepted,
        elapsed_sec=round(time.monotonic() - t0, 3),
        reason=san_reason,
    )


def _sarif_from_report(report: VerificationReport, sarif_path: Path) -> Path:
    rev = str(report.provenance.get("base_revision", ""))
    results: list[dict[str, Any]] = []
    for d in report.confirmed_defects:
        results.append(
            make_sarif_result(
                rule_id=str(d.get("rule_id", "SG001")),
                level="error",
                defect_class=str(d.get("defect_class", "unknown")),
                message=str(d.get("message", "")),
                file_path=str(d.get("file", "unknown.c")),
                function_name=str(d.get("function") or "") or None,
                start_line=int(d.get("line", 1)),
                source_revision=rev,
                discovery_method="streamguard_dynamic_verifier",
                verification_schedule=str(d.get("schedule", "")),
                evidence=str(d.get("message", "")),
                severity="high",
                pov_path=d.get("pov_path"),
                confirmed=True,
            )
        )
    for w in report.diagnostics:
        if w.get("confirmed"):
            continue
        results.append(
            make_sarif_result(
                rule_id=str(w.get("rule_id", "SG004")),
                level="warning",
                defect_class=str(w.get("defect_class", "ast_early_return_leak")),
                message=str(w.get("message", "")),
                file_path=str(w.get("file", "unknown.c")),
                function_name=str(w.get("function") or "") or None,
                start_line=int(w.get("line", 1)),
                source_revision=rev,
                discovery_method=(
                    "streamguard_baseline_comparison"
                    if w.get("rule_id") == "SG006"
                    else (
                        "streamguard_ast_allocation_growth"
                        if w.get("rule_id") == "SG007"
                        else "streamguard_tree_sitter_ast_diff"
                    )
                ),
                verification_schedule=str(w.get("schedule") or "static_diff"),
                evidence=str(w.get("message", "")),
                severity="low" if w.get("rule_id") == "SG006" else "medium",
                confirmed=False,
            )
        )
    doc = build_sarif_log(results)
    return write_sarif_file(sarif_path, doc)


def run_oss_crs_verification(
    *,
    work_dir: Path = Path("/work"),
    builder_name: str = "default-build",
    strict_ast_reject: bool = False,
) -> list[VerificationReport]:
    """Execute end-to-end OSS-CRS bug-fixing verification using LocalCRSUtils."""
    from libCRS.base import DataType  # type: ignore
    from libCRS.local import LocalCRSUtils  # type: ignore

    crs = LocalCRSUtils()
    work_dir.mkdir(parents=True, exist_ok=True)
    log_link = work_dir / "logs"
    if not log_link.exists():
        crs.register_log_dir(log_link)

    base_build = work_dir / "base_build"
    base_src = work_dir / "base_src"
    fetch_patches = work_dir / "fetch" / "patches"
    fetch_diffs = work_dir / "fetch" / "diffs"
    fetch_povs = work_dir / "fetch" / "povs"
    reports_dir = work_dir / "output" / "reports"
    sarif_dir = work_dir / "output" / "bug-candidates"
    accepted_dir = work_dir / "output" / "patches"
    for d in (fetch_patches, fetch_diffs, fetch_povs, reports_dir, sarif_dir, accepted_dir):
        d.mkdir(parents=True, exist_ok=True)

    crs.download_build_output("build", base_build)
    try:
        crs.download_build_output("src", base_src)
    except Exception:
        # Preserve /OSS_CRS_TARGET_SOURCE read-only mount if build did not bundle src
        target_mount = Path("/OSS_CRS_TARGET_SOURCE")
        if target_mount.is_dir():
            shutil.copytree(
                target_mount,
                base_src,
                dirs_exist_ok=True,
                symlinks=True,
                ignore_dangling_symlinks=True,
            )
        else:
            raise

    crs.fetch(DataType.PATCH, fetch_patches)
    crs.fetch(DataType.DIFF, fetch_diffs)
    crs.fetch(DataType.POV, fetch_povs)

    candidates = sorted(p for p in [*fetch_patches.iterdir(), *fetch_diffs.iterdir()] if p.is_file() and not p.name.startswith("."))
    povs = sorted(p for p in fetch_povs.iterdir() if p.is_file() and not p.name.startswith("."))
    harness = os.environ.get("OSS_CRS_TARGET_HARNESS", "")
    sanitizer = os.environ.get("SANITIZER", "address")
    target_kind = os.environ.get("STREAMGUARD_TARGET") or detect_target_kind(base_src)
    base_rev = _git_rev_or_tree(base_src)

    if not candidates:
        empty_report = VerificationReport(
            verdict="INCONCLUSIVE",
            summary="No candidate patches found in FETCH_DIR/patches or FETCH_DIR/diffs",
            provenance={"mode": "oss_crs", "base_revision": base_rev, "harness": harness, "sanitizer": sanitizer},
            stages={"fetch": {"patches": 0, "diffs": 0}},
        )
        rep_file = reports_dir / "streamguard_summary.json"
        rep_file.write_text(json.dumps(empty_report.to_dict(), indent=2) + "\n", encoding="utf-8")
        crs.submit(DataType.REPORT, rep_file)
        return [empty_report]

    reports: list[VerificationReport] = []
    for patch in candidates:
        t0 = time.monotonic()
        patch_hash = _sha256_bytes(patch.read_bytes())
        slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", patch.stem or patch.name)[:48]
        pwork = work_dir / "verify" / f"{slug}_{patch_hash[:8]}"
        pwork.mkdir(parents=True, exist_ok=True)
        iso_src = pwork / "patched_src"
        if iso_src.exists():
            shutil.rmtree(iso_src)

        stage_a = _apply_patch_isolated(base_src, patch, iso_src)
        stage_a_root = _resolve_patch_source_root(base_src, stage_a.get("changed_files", []))
        stage_b = (
            _run_ast_stage(stage_a_root, iso_src, stage_a["changed_files"])
            if stage_a["status"] == "pass"
            else {"status": "skipped", "new_regressions": []}
        )

        diagnostics = [
            {
                "rule_id": "SG004",
                "defect_class": "ast_early_return_leak",
                "file": reg["file"],
                "function": reg["function"],
                "line": reg["line"],
                "status": reg["status"],
                "confirmed": False,
                "message": reg["reason"],
            }
            for reg in stage_b.get("new_regressions", [])
        ]
        confirmed: list[dict[str, Any]] = []
        provenance: dict[str, Any] = {
            "mode": "oss_crs",
            "base_revision": base_rev,
            "patch_path": str(patch),
            "patch_sha256": patch_hash,
            "target_kind": target_kind,
            "harness": harness or None,
            "sanitizer": sanitizer,
        }

        verdict: Verdict
        summary: str
        stages: dict[str, Any] = {"stage_a_patch": stage_a, "stage_b_ast": stage_b}

        if stage_a["status"] != "pass":
            verdict = "REJECT" if stage_a["status"] == "reject" else "INCONCLUSIVE"
            summary = f"Stage A failed: {stage_a['reason']}"
            if verdict == "REJECT":
                confirmed.append(
                    {
                        "rule_id": "SG005",
                        "defect_class": stage_a["reason"],
                        "schedule": "apply_patch",
                        "file": stage_a["changed_files"][0] if stage_a["changed_files"] else patch.name,
                        "line": 1,
                        "message": stage_a.get("detail") or stage_a["reason"],
                    }
                )
        else:
            # Build patched target through OSS-CRS builder-sidecar
            build_resp = pwork / "apply_patch_build"
            rc_build = crs.apply_patch_build(patch, build_resp, builder_name=builder_name)
            build_stderr = (build_resp / "stderr.log").read_text(errors="replace")[-2000:] if (build_resp / "stderr.log").exists() else ""
            if rc_build != 0 or not (build_resp / "rebuild_id").exists():
                infra_fail = "unavailable" in build_stderr.lower() or "timed out" in build_stderr.lower()
                verdict = "INCONCLUSIVE" if infra_fail else "REJECT"
                summary = f"Builder sidecar failed (rc={rc_build})"
                stages["stage_c_build"] = {"status": "fail", "exit_code": rc_build, "stderr_tail": build_stderr}
                if verdict == "REJECT":
                    confirmed.append(
                        {
                            "rule_id": "SG005",
                            "defect_class": "build_failed",
                            "schedule": "apply_patch_build",
                            "file": stage_a["changed_files"][0],
                            "line": 1,
                            "message": build_stderr[-400:] or f"apply-patch-build exit={rc_build}",
                        }
                    )
            else:
                patched_rid = int((build_resp / "rebuild_id").read_text().strip())
                provenance["rebuild_id"] = patched_rid
                rebuilt_bin_dir = pwork / "rebuilt_build"
                crs.download_build_output("build", rebuilt_bin_dir, rebuild_id=patched_rid)
                rebuilt_sha = (
                    _sha256_bytes((rebuilt_bin_dir / harness).read_bytes())
                    if harness and (rebuilt_bin_dir / harness).is_file()
                    else None
                )
                orig_sha = (
                    _sha256_bytes((base_build / harness).read_bytes())
                    if harness and (base_build / harness).is_file()
                    else None
                )
                provenance["orig_binary_sha256"] = orig_sha
                provenance["rebuilt_binary_sha256"] = rebuilt_sha
                stages["stage_c_build"] = {
                    "status": "pass",
                    "rebuild_id": patched_rid,
                    "binary_changed": rebuilt_sha != orig_sha if (rebuilt_sha and orig_sha) else None,
                }

                # Execute PoVs against original and rebuilt targets via runner-sidecar
                pov_checks: list[dict[str, Any]] = []
                incomplete_reason: str | None = None
                if povs:
                    if not harness:
                        incomplete_reason = "OSS_CRS_TARGET_HARNESS not set for PoV replay"
                    else:
                        for pov in povs:
                            before_resp = pwork / f"pov_before_{pov.stem}"
                            rc_before = crs.run_pov(pov, harness, before_resp)
                            after_resp = pwork / f"pov_after_{pov.stem}"
                            rc_after = crs.run_pov(pov, harness, after_resp, rebuild_id=str(patched_rid))
                            after_err = (after_resp / "stderr.log").read_text(errors="replace")[-1500:] if (after_resp / "stderr.log").exists() else ""
                            pov_checks.append(
                                {
                                    "pov": pov.name,
                                    "before_rc": rc_before,
                                    "after_rc": rc_after,
                                    "stderr_tail": after_err,
                                }
                            )
                            if rc_after in (124, 127):
                                incomplete_reason = f"run-pov incomplete for {pov.name} (rc={rc_after})"
                                break
                            if rc_after != 0:
                                san_kind = _classify_sanitizer_output(after_err) or "pov_still_crashes"
                                confirmed.append(
                                    {
                                        "rule_id": "SG002" if san_kind == "leak_sanitizer" else "SG001",
                                        "defect_class": san_kind,
                                        "schedule": f"run_pov:{pov.name}",
                                        "file": stage_a["changed_files"][0],
                                        "line": 1,
                                        "message": f"Patched build failed PoV '{pov.name}' (rc={rc_after})",
                                        "pov_path": str(pov),
                                    }
                                )
                                break
                stages["stage_c_pov"] = {"runs": pov_checks}

                # Execute project bundled tests via apply_patch_test
                test_resp = pwork / "apply_patch_test"
                rc_test = crs.apply_patch_test(patch, test_resp)
                test_out = (test_resp / "stdout.log").read_text(errors="replace") if (test_resp / "stdout.log").exists() else ""
                test_err = (test_resp / "stderr.log").read_text(errors="replace") if (test_resp / "stderr.log").exists() else ""
                no_test_script = "No test script" in test_out or "No test script" in test_err or "test.sh: No such file" in test_err
                stages["stage_e_project_test"] = {
                    "exit_code": rc_test,
                    "no_test_script": no_test_script,
                    "stderr_tail": test_err[-1000:],
                }
                if rc_test != 0 and not no_test_script:
                    if "unavailable" in test_err.lower() or "timed out" in test_err.lower():
                        incomplete_reason = incomplete_reason or "apply-patch-test timed out or unavailable"
                    else:
                        confirmed.append(
                            {
                                "rule_id": "SG003",
                                "defect_class": "project_test_failed",
                                "schedule": "apply_patch_test",
                                "file": stage_a["changed_files"][0],
                                "line": 1,
                                "message": f"apply-patch-test failed (exit={rc_test}): {test_err[-300:].strip()}",
                            }
                        )

                # Run StreamGuard incremental + differential target harness if supported C target
                sg_extra_ok = False
                if target_kind is not None:
                    sg_rep = verify_patch_local(
                        base_src=base_src,
                        patch_path=patch,
                        target_kind=target_kind,
                        pov_paths=povs,
                        sanitizer="address" if sanitizer == "address" else "undefined",
                        strict_ast_reject=strict_ast_reject,
                    )
                    stages["stage_d_streamguard"] = sg_rep.stages
                    confirmed.extend(sg_rep.confirmed_defects)
                    if sg_rep.verdict == "INCONCLUSIVE":
                        incomplete_reason = incomplete_reason or sg_rep.summary
                    else:
                        sg_extra_ok = True

                has_any_check = bool(pov_checks) or (rc_test == 0 and not no_test_script) or sg_extra_ok
                if confirmed:
                    verdict = "REJECT"
                    summary = f"Rejected: {confirmed[0]['defect_class']}"
                elif incomplete_reason or not has_any_check:
                    verdict = "INCONCLUSIVE"
                    summary = incomplete_reason or "No executable PoV, project test.sh, or supported target harness ran"
                elif strict_ast_reject and diagnostics:
                    verdict = "REJECT"
                    summary = f"Rejected on strict AST cleanup regression ({diagnostics[0]['file']}:{diagnostics[0]['line']})"
                else:
                    verdict = "ACCEPT"
                    summary = "Accepted: build, PoVs/tests, and StreamGuard schedules passed"

        report = VerificationReport(
            verdict=verdict,
            summary=summary,
            provenance=provenance,
            stages={**stages, "stage_f_verdict": {"verdict": verdict, "summary": summary}},
            diagnostics=diagnostics,
            confirmed_defects=confirmed,
            elapsed_sec=round(time.monotonic() - t0, 3),
        )
        reports.append(report)

        rep_file = reports_dir / f"{slug}_{patch_hash[:8]}.verify.json"
        rep_file.write_text(json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8")
        crs.submit(DataType.REPORT, rep_file)

        if confirmed or diagnostics:
            sarif_file = sarif_dir / f"{slug}_{patch_hash[:8]}.sarif.json"
            _sarif_from_report(report, sarif_file)
            crs.submit(DataType.BUG_CANDIDATE, sarif_file)

        if verdict == "ACCEPT":
            acc = accepted_dir / f"{slug}_{patch_hash[:8]}.diff"
            shutil.copy2(patch, acc)
            crs.submit(DataType.PATCH, acc)

    return reports


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="StreamGuard 6-stage deterministic C patch verifier.")
    ap.add_argument("--mode", choices=("local", "oss-crs"), default="local")
    ap.add_argument("--src", type=Path, help="Original unpatched target source directory (local mode).")
    ap.add_argument("--patch", type=Path, help="Unified diff patch file to verify (local mode).")
    ap.add_argument("--target", type=str, default=None, choices=("libexpat", "hiredis", "nghttp2", "picohttpparser"))
    ap.add_argument("--pov", type=Path, action="append", default=[], help="Optional PoV file(s).")
    ap.add_argument("--harness-c", type=Path, default=None, help="Optional custom C harness source.")
    ap.add_argument("--sanitizer", type=str, default="address", choices=tuple(SANITIZER_FLAGS.keys()))
    ap.add_argument("--strict-ast", action="store_true", help="Treat unconfirmed AST regressions as REJECT.")
    ap.add_argument("--out", type=Path, default=None, help="Write JSON verification report here.")
    ap.add_argument("--sarif-out", type=Path, default=None, help="Optional SARIF 2.1.0 bug-candidate output path.")
    ap.add_argument("--work-dir", type=Path, default=Path("/work"), help="OSS-CRS container workspace.")
    ap.add_argument("--builder-name", type=str, default="default-build")
    args = ap.parse_args(argv)

    if args.mode == "oss-crs":
        reports = run_oss_crs_verification(
            work_dir=args.work_dir,
            builder_name=args.builder_name,
            strict_ast_reject=args.strict_ast,
        )
        if args.out is not None:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps([r.to_dict() for r in reports], indent=2) + "\n", encoding="utf-8")
        return 0 if all(r.verdict == "ACCEPT" for r in reports) else (2 if any(r.verdict == "INCONCLUSIVE" for r in reports) else 1)

    if args.src is None or args.patch is None:
        ap.error("--src and --patch are required in local mode")

    report = verify_patch_local(
        base_src=args.src,
        patch_path=args.patch,
        target_kind=args.target,
        pov_paths=args.pov,
        harness_c=args.harness_c,
        sanitizer=args.sanitizer,
        strict_ast_reject=args.strict_ast,
    )
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8")
    else:
        print(json.dumps(report.to_dict(), indent=2))
    if args.sarif_out is not None:
        _sarif_from_report(report, args.sarif_out)
    return 0 if report.verdict == "ACCEPT" else (2 if report.verdict == "INCONCLUSIVE" else 1)


if __name__ == "__main__":
    raise SystemExit(main())
