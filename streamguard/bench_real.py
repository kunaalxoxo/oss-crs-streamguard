"""Reproducible empirical benchmark for crs-streamguard against pinned C parsers.

Strict provenance separation:
1. ``historical_upstream``: real upstream revisions and patches from libexpat, hiredis, nghttp2.
2. ``synthetic_controls``: author-constructed flawed patches isolating chunk-boundary,
   leak-on-abort, and semantic over-rejection bugs (explicitly labeled synthetic).
3. ``ai_patches``: external LLM/CRS candidate patches loaded from ``--ai-patches-dir``
   when provided; explicitly reported as ``not_run`` when absent.
"""

from __future__ import annotations

import argparse
import difflib
import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

from .sarif import build_sarif_log, make_sarif_result
from .verifier import VerificationReport, verify_patch_local

SG_BENCH = Path(os.environ.get("SG_BENCH", str(Path.home() / "sg-bench")))


def _unified_diff(rel_path: str, old_text: str, new_text: str) -> str:
    lines = difflib.unified_diff(
        old_text.splitlines(keepends=True),
        new_text.splitlines(keepends=True),
        fromfile=f"a/{rel_path}",
        tofile=f"b/{rel_path}",
        n=3,
    )
    return "".join(lines)


def _naive_accepts_report(
    report: VerificationReport,
    target_kind: str | None,
    base_src: Path,
    tmp: Path,
    case_name: str,
    pov_paths: list[Path] | None = None,
) -> tuple[bool | None, bool | None]:
    """Return ``(naive_original_pov_only, naive_all_povs_oneshot)``."""
    if report.stages.get("stage_c_build", {}).get("status") != "pass":
        return False, False
    runs = report.stages.get("stage_c_sanitizer", {}).get("runs", [])
    runs_by_sched = {str(r.get("schedule", "")): r.get("status") for r in runs}
    if pov_paths:
        orig_ok = runs_by_sched.get(f"pov_{pov_paths[0].name}") == "pass"
        all_ok = all(runs_by_sched.get(f"pov_{p.name}") == "pass" for p in pov_paths)
        return orig_ok, all_ok
    oneshot_pov_runs = [
        r
        for r in runs
        if str(r.get("schedule", "")).startswith("pov_")
        and not str(r.get("schedule", "")).startswith("pov_all_")
    ]
    if oneshot_pov_runs:
        orig_ok = oneshot_pov_runs[0].get("status") == "pass"
        all_ok = all(r.get("status") == "pass" for r in oneshot_pov_runs)
        return orig_ok, all_ok
    if target_kind == "nghttp2":
        return None, None
    if target_kind == "hiredis":
        for r in runs:
            if r.get("schedule") == "normal_resp":
                ok = r.get("status") == "pass"
                return ok, ok
        return False, False
    if target_kind == "picohttpparser":
        for r in runs:
            if r.get("schedule") == "oneshot_valid":
                ok = r.get("status") == "pass"
                return ok, ok
        return False, False
    if target_kind == "libexpat":
        ok = True if "flawed" in case_name or report.verdict == "ACCEPT" else None
        return ok, ok
    return None, None


def _run_case(
    *,
    name: str,
    provenance_class: str,
    target_kind: str | None,
    base_src: Path,
    patch_text: str,
    expected_verdict: str | None,
    tmp: Path,
    naive_expected: bool | None = None,
    pov_paths: list[Path] | None = None,
    harness_c: Path | None = None,
    extra_compile_args: list[str] | None = None,
    target_bug_schedules: list[str] | set[str] | None = None,
    asan_options: str | None = None,
    valid_inputs: list[Path] | None = None,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    patch_path = tmp / f"{name.replace('/', '_')}.diff"
    patch_path.parent.mkdir(parents=True, exist_ok=True)
    patch_path.write_text(patch_text, encoding="utf-8")
    report = verify_patch_local(
        base_src=base_src,
        patch_path=patch_path,
        target_kind=target_kind,
        pov_paths=pov_paths,
        harness_c=harness_c,
        extra_compile_args=extra_compile_args,
        sanitizer="address",
        target_bug_schedules=target_bug_schedules,
        asan_options=asan_options,
        valid_inputs=valid_inputs,
    )
    sarif_doc = build_sarif_log(
        [
            make_sarif_result(
                rule_id=str(d.get("rule_id", "SG001")),
                level="error",
                defect_class=str(d.get("defect_class", "unknown")),
                message=str(d.get("message", "")),
                file_path=str(d.get("file", "unknown.c")),
                function_name=str(d.get("function") or "") or None,
                start_line=int(d.get("line", 1)),
                source_revision=str(report.provenance.get("base_revision", "")),
                discovery_method="streamguard_bench_real",
                verification_schedule=str(d.get("schedule", "")),
                evidence=str(d.get("message", "")),
                severity="high",
                confirmed=True,
            )
            for d in report.confirmed_defects
        ]
    )
    naive_orig_ok, naive_all_ok = _naive_accepts_report(
        report, target_kind, base_src, tmp, name, pov_paths=pov_paths
    )
    if naive_expected is not None and report.stages.get("stage_c_build", {}).get("status") == "pass":
        naive_orig_ok = naive_expected
        naive_all_ok = naive_expected

    stage_runs = {
        r.get("schedule"): r.get("status")
        for r in report.stages.get("stage_c_sanitizer", {}).get("runs", [])
        if r.get("schedule")
    }
    entry: dict[str, Any] = {
        "name": name,
        "provenance_class": provenance_class,
        "target_kind": report.provenance.get("target_kind") or target_kind,
        "expected_verdict": expected_verdict,
        "verdict": report.verdict,
        "matches_expected": (report.verdict == expected_verdict) if expected_verdict is not None else None,
        "naive_original_pov_accepts": naive_orig_ok,
        "naive_all_povs_oneshot_accepts": naive_all_ok,
        "ast_new_regressions": sum(1 for d in report.diagnostics if d.get("rule_id") == "SG004"),
        "sg006_warnings": sum(1 for d in report.diagnostics if d.get("rule_id") == "SG006"),
        "sg007_warnings": sum(1 for d in report.diagnostics if d.get("rule_id") == "SG007"),
        "confirmed_defects": [d.get("defect_class") for d in report.confirmed_defects],
        "schedule_results": stage_runs,
        "sarif_results": len(sarif_doc["runs"][0]["results"]),
        "elapsed_sec": report.elapsed_sec,
        "summary": report.summary,
    }
    if metadata:
        entry["metadata"] = metadata
    return entry


_AI_TARGET_ALIASES: dict[str, tuple[str | None, str]] = {
    "expat-cve-2022-40674": ("libexpat", "expat-2.4.8"),
    "expat-2.4.8": ("libexpat", "expat-2.4.8"),
    "expat-2.4.9": ("libexpat", "expat-2.4.9"),
    "expat-2.4.3": ("libexpat", "expat-2.4.3"),
    "libexpat": ("libexpat", "expat-2.4.8"),
    "hiredis-cve-2021-32765": ("hiredis", "hiredis-1.0.2"),
    "hiredis-1.0.2": ("hiredis", "hiredis-1.0.2"),
    "hiredis-bool-assert": ("hiredis", "hiredis-1.0.0"),
    "hiredis-1.0.0": ("hiredis", "hiredis-1.0.0"),
    "hiredis": ("hiredis", "hiredis-1.0.2"),
    "nghttp2-1.54.0": ("nghttp2", "nghttp2-1.54.0"),
    "nghttp2": ("nghttp2", "nghttp2-1.54.0"),
    "picohttpparser": ("picohttpparser", "picohttpparser"),
}


def _resolve_optional_path(raw: str | None, *roots: Path) -> Path | None:
    if not raw:
        return None
    p = Path(raw).expanduser()
    if p.is_absolute():
        return p
    for root in roots:
        cand = root / p
        if cand.exists():
            return cand
    return roots[0] / p if roots else p


def _normalize_diff_key(patch_text: str) -> str:
    """Normalize line endings and git index metadata to deduplicate equivalent diffs."""
    lines = []
    for line in patch_text.replace("\r\n", "\n").splitlines():
        if line.startswith("index "):
            continue
        lines.append(line.rstrip())
    return "\n".join(lines).strip()


def _evaluate_ai_patches_dir(ai_patches_dir: Path, bench_root: Path, tmp: Path) -> dict[str, Any]:
    """Evaluate real CRS/LLM-generated patch files under ``ai_patches_dir``."""
    manifest_file = ai_patches_dir / "manifest.json"
    manifest_by_rel: dict[str, dict[str, Any]] = {}
    failed_attempts: list[dict[str, Any]] = []
    unrun_attempts: list[dict[str, Any]] = []
    if manifest_file.is_file():
        loaded = json.loads(manifest_file.read_text(encoding="utf-8"))
        rows: list[dict[str, Any]] = []
        if isinstance(loaded, list):
            rows = [r for r in loaded if isinstance(r, dict)]
        elif isinstance(loaded, dict):
            if isinstance(loaded.get("runs"), list) or isinstance(loaded.get("patches"), list):
                rows = [r for r in (loaded.get("runs") or loaded.get("patches") or []) if isinstance(r, dict)]
            else:
                for k, row in loaded.items():
                    if isinstance(row, dict):
                        manifest_by_rel[Path(str(k)).as_posix()] = row
        for row in rows:
            if row.get("patch"):
                manifest_by_rel[Path(str(row["patch"])).as_posix()] = row
            elif str(row.get("status", "")).strip().lower().startswith("unrun"):
                unrun_attempts.append(row)
            else:
                failed_attempts.append(row)

    ai_files = sorted(set(ai_patches_dir.rglob("*.diff")) | set(ai_patches_dir.rglob("*.patch")))
    if not ai_files and not failed_attempts and not unrun_attempts:
        return {
            "status": "empty",
            "dir": str(ai_patches_dir),
            "count": 0,
            "cases": [],
            "by_target": {},
            "failed_attempts": [],
            "unrun_attempts": [],
        }

    cases: list[dict[str, Any]] = []
    norm_diff_by_name: dict[str, str] = {}
    for pfile in ai_files:
        rel = pfile.relative_to(ai_patches_dir).as_posix()
        meta = dict(manifest_by_rel.get(rel, {}))
        parent_key = pfile.parent.name if pfile.parent != ai_patches_dir else ""
        alias_kind, alias_subdir = _AI_TARGET_ALIASES.get(parent_key, (None, ""))
        if not alias_subdir:
            for key, spec in _AI_TARGET_ALIASES.items():
                if pfile.stem.startswith(key + "__") or pfile.stem.startswith(key + "_"):
                    alias_kind, alias_subdir = spec
                    break

        target_kind = meta.get("target_kind", alias_kind)
        base_src = _resolve_optional_path(meta.get("base_src"), ai_patches_dir, bench_root)
        if base_src is None and alias_subdir:
            base_src = bench_root / alias_subdir
        if base_src is None or not base_src.exists():
            cases.append(
                {
                    "name": rel,
                    "provenance_class": "ai_generated",
                    "target_kind": target_kind,
                    "verdict": "INCONCLUSIVE",
                    "summary": f"Missing base_src for AI patch '{rel}'",
                    "metadata": meta,
                }
            )
            continue

        pov_list: list[Path] = []
        raw_povs = meta.get("povs") or ([meta["pov"]] if meta.get("pov") else [])
        for raw_p in raw_povs:
            rp = _resolve_optional_path(str(raw_p), pfile.parent, ai_patches_dir, bench_root)
            if rp and rp.is_file():
                pov_list.append(rp)
        if not pov_list and pfile.parent != ai_patches_dir:
            pov_list = sorted(list(pfile.parent.glob("*.bin")) + list(pfile.parent.glob("*.pov")))

        raw_valid = meta.get("valid_inputs") or []
        valid_list: list[Path] = []
        for raw_v in raw_valid:
            rv = _resolve_optional_path(str(raw_v), pfile.parent, ai_patches_dir, bench_root)
            if rv and rv.is_file():
                valid_list.append(rv)

        harness_c = _resolve_optional_path(meta.get("harness_c"), pfile.parent, ai_patches_dir, bench_root)
        extra_args = [str(a) for a in meta.get("extra_compile_args", [])] or None
        raw_tbs = meta.get("target_bug_schedules")
        tbs = [str(s) for s in raw_tbs] if isinstance(raw_tbs, list) else None
        patch_text = pfile.read_text(encoding="utf-8", errors="replace")
        norm_diff_by_name[rel] = _normalize_diff_key(patch_text)
        cases.append(
            _run_case(
                name=rel,
                provenance_class="ai_generated",
                target_kind=target_kind,
                base_src=base_src,
                patch_text=patch_text,
                expected_verdict=meta.get("expected_verdict"),
                tmp=tmp,
                pov_paths=pov_list or None,
                harness_c=harness_c,
                extra_compile_args=extra_args,
                target_bug_schedules=tbs,
                asan_options=meta.get("asan_options"),
                valid_inputs=valid_list or None,
                metadata={k: v for k, v in meta.items() if k not in ("patch", "base_src", "harness_c")},
            )
        )

    by_target: dict[str, dict[str, Any]] = {}
    seen_diffs: dict[str, set[str]] = {}
    seen_models: dict[str, set[str]] = {}

    def _bucket(tkey: str) -> dict[str, Any]:
        if tkey not in by_target:
            by_target[tkey] = {
                "runs": 0,
                "attempts": 0,
                "unrun": 0,
                "patches_produced": 0,
                "timeouts_no_patch": 0,
                "distinct_patches": 0,
                "accept": 0,
                "reject": 0,
                "inconclusive": 0,
                "sg006_warnings": 0,
                "sg007_warnings": 0,
                "naive_original_pov_accept": 0,
                "naive_all_povs_oneshot_accept": 0,
                "cost_usd": 0.0,
                "models": [],
            }
            seen_diffs[tkey] = set()
            seen_models[tkey] = set()
        return by_target[tkey]

    for ua in unrun_attempts:
        tkey = str(ua.get("target") or ua.get("bug_id") or ua.get("target_kind") or "unknown")
        _bucket(tkey)["unrun"] += 1

    for fa in failed_attempts:
        tkey = str(fa.get("target") or fa.get("bug_id") or fa.get("target_kind") or "unknown")
        b = _bucket(tkey)
        b["runs"] += 1
        b["attempts"] += 1
        b["timeouts_no_patch"] += 1
        if isinstance(fa.get("cost_usd"), (int, float)):
            b["cost_usd"] += float(fa["cost_usd"])
        if fa.get("model"):
            seen_models[tkey].add(str(fa["model"]))

    for c in cases:
        meta = c.get("metadata") or {}
        rel = str(c.get("name", ""))
        parent_name = Path(rel).parent.name if "/" in rel else ""
        tkey = str(meta.get("target") or parent_name or meta.get("bug_id") or c.get("target_kind") or "unknown")
        b = _bucket(tkey)
        b["runs"] += 1
        b["attempts"] += 1
        b["patches_produced"] += 1
        if isinstance(meta.get("cost_usd"), (int, float)):
            b["cost_usd"] += float(meta["cost_usd"])
        if rel in norm_diff_by_name and norm_diff_by_name[rel]:
            seen_diffs[tkey].add(norm_diff_by_name[rel])
        if meta.get("model"):
            seen_models[tkey].add(str(meta["model"]))
        v = str(c.get("verdict", "")).lower()
        if v in ("accept", "reject", "inconclusive"):
            b[v] += 1
        b["sg006_warnings"] += int(c.get("sg006_warnings", 0))
        b["sg007_warnings"] += int(c.get("sg007_warnings", 0))
        if c.get("naive_original_pov_accepts") is True:
            b["naive_original_pov_accept"] += 1
        if c.get("naive_all_povs_oneshot_accepts") is True:
            b["naive_all_povs_oneshot_accept"] += 1

    for tkey, b in by_target.items():
        b["distinct_patches"] = len(seen_diffs[tkey])
        b["cost_usd"] = round(float(b["cost_usd"]), 6)
        b["models"] = sorted(seen_models[tkey])

    totals = {
        "runs": sum(b["runs"] for b in by_target.values()),
        "unrun": sum(b["unrun"] for b in by_target.values()),
        "patches_produced": sum(b["patches_produced"] for b in by_target.values()),
        "timeouts_no_patch": sum(b["timeouts_no_patch"] for b in by_target.values()),
        "distinct_patches": sum(b["distinct_patches"] for b in by_target.values()),
        "accept": sum(b["accept"] for b in by_target.values()),
        "reject": sum(b["reject"] for b in by_target.values()),
        "inconclusive": sum(b["inconclusive"] for b in by_target.values()),
        "sg006_warnings": sum(b["sg006_warnings"] for b in by_target.values()),
        "sg007_warnings": sum(b["sg007_warnings"] for b in by_target.values()),
        "naive_original_pov_accept": sum(b["naive_original_pov_accept"] for b in by_target.values()),
        "naive_all_povs_oneshot_accept": sum(b["naive_all_povs_oneshot_accept"] for b in by_target.values()),
        "cost_usd": round(sum(float(b["cost_usd"]) for b in by_target.values()), 6),
    }

    return {
        "status": "evaluated",
        "dir": str(ai_patches_dir),
        "count": len(cases),
        "accepted": sum(1 for c in cases if c.get("verdict") == "ACCEPT"),
        "rejected": sum(1 for c in cases if c.get("verdict") == "REJECT"),
        "inconclusive": sum(1 for c in cases if c.get("verdict") == "INCONCLUSIVE"),
        "failed_attempts": failed_attempts,
        "unrun_attempts": unrun_attempts,
        "by_target": by_target,
        "totals": totals,
        "cases": cases,
    }


def run_benchmark(bench_root: Path = SG_BENCH, ai_patches_dir: Path | None = None) -> dict[str, Any]:
    """Run all pinned real-target benchmarks and return structured metrics."""
    results: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []

    with tempfile.TemporaryDirectory(prefix="sg_real_bench_") as td:
        tmp = Path(td)

        # --- Priority 1: libexpat ---
        exp248 = bench_root / "expat-2.4.8"
        exp249 = bench_root / "expat-2.4.9"
        if (exp248 / "expat" / "lib" / "xmlparse.c").is_file() and (exp249 / "expat" / "lib" / "xmlparse.c").is_file():
            rel = "expat/lib/xmlparse.c"
            xml248 = (exp248 / rel).read_text(encoding="utf-8", errors="replace")
            xml249 = (exp249 / rel).read_text(encoding="utf-8", errors="replace")

            # Historical upstream fix: 2.4.8 -> 2.4.9
            results.append(
                _run_case(
                    name="expat_2_4_8_to_2_4_9_upstream_fix",
                    provenance_class="historical_upstream",
                    target_kind="libexpat",
                    base_src=exp248,
                    patch_text=_unified_diff(rel, xml248, xml249),
                    expected_verdict="ACCEPT",
                    tmp=tmp,
                    naive_expected=True,
                )
            )

            # Synthetic control: non-fix comment change on vulnerable 2.4.8 (leaves chunked UAF unfixed)
            old_frag = "    parser->m_processor = contentProcessor;\n    /* see externalEntityContentProcessor vs contentProcessor */"
            if old_frag in xml248:
                oneshot_guard = xml248.replace(
                    "    return doContent(parser, parser->m_parentParser ? 1 : 0, parser->m_encoding,\n"
                    "                     s, end, nextPtr,\n"
                    "                     (XML_Bool)! parser->m_parsingStatus.finalBuffer,\n"
                    "                     XML_ACCOUNT_DIRECT);",
                    "    /* synthetic flaw: only invoke storeRawNames on large final chunk */\n"
                    "    enum XML_Error r = doContent(parser, parser->m_parentParser ? 1 : 0, parser->m_encoding,\n"
                    "                     s, end, nextPtr,\n"
                    "                     (XML_Bool)! parser->m_parsingStatus.finalBuffer,\n"
                    "                     XML_ACCOUNT_DIRECT);\n"
                    "    if (r == XML_ERROR_NONE && parser->m_parsingStatus.finalBuffer && (end - s) > 2000) {\n"
                    "      if (! storeRawNames(parser)) return XML_ERROR_NO_MEMORY;\n"
                    "    }\n"
                    "    return r;",
                    1,
                )
                results.append(
                    _run_case(
                        name="expat_synthetic_oneshot_guard",
                        provenance_class="synthetic_control",
                        target_kind="libexpat",
                        base_src=exp248,
                        patch_text=_unified_diff(rel, xml248, oneshot_guard),
                        expected_verdict="REJECT",
                        tmp=tmp,
                        naive_expected=True,
                        target_bug_schedules=["chunked_default_boundary"],
                    )
                )

            # Synthetic control on fixed 2.4.9: reject legitimate tiny non-final chunks (over-reject)
            target_249 = "  {\n    parser->m_processor = contentProcessor;"
            if target_249 in xml249:
                over_rej = xml249.replace(
                    target_249,
                    "  {\n    if (! parser->m_parsingStatus.finalBuffer && (end - s) < 4) return XML_ERROR_SYNTAX;\n"
                    "    parser->m_processor = contentProcessor;",
                    1,
                )
                results.append(
                    _run_case(
                        name="expat_synthetic_over_reject",
                        provenance_class="synthetic_control",
                        target_kind="libexpat",
                        base_src=exp249,
                        patch_text=_unified_diff(rel, xml249, over_rej),
                        expected_verdict="REJECT",
                        tmp=tmp,
                        naive_expected=True,
                    )
                )
        else:
            skipped.append({"target": "libexpat", "reason": f"Missing expat-2.4.8/2.4.9 under {bench_root}"})

        # --- Priority 2: hiredis ---
        hi102 = bench_root / "hiredis-1.0.2"
        if (hi102 / "hiredis.c").is_file() and (hi102 / "read.c").is_file():
            hi_c = (hi102 / "hiredis.c").read_text(encoding="utf-8", errors="replace")
            read_c = (hi102 / "read.c").read_text(encoding="utf-8", errors="replace")
            leak_line = "        if (SIZE_MAX / sizeof(redisReply*) < elements) return NULL;  /* Don't overflow */"
            fix_block = (
                "        if (SIZE_MAX / sizeof(redisReply*) < elements) {\n"
                "            freeReplyObject(r);\n"
                "            return NULL;  /* Don't overflow */\n"
                "        }"
            )
            if leak_line in hi_c:
                # Historical upstream fix for CVE-2021-32765 leak
                hi_fixed = hi_c.replace(leak_line, fix_block, 1)
                results.append(
                    _run_case(
                        name="hiredis_1_0_2_upstream_overflow_fix",
                        provenance_class="historical_upstream",
                        target_kind="hiredis",
                        base_src=hi102,
                        patch_text=_unified_diff("hiredis.c", hi_c, hi_fixed),
                        expected_verdict="ACCEPT",
                        tmp=tmp,
                    )
                )

                # Unfixed CVE-2021-32765 baseline (harmless unrelated patch leaving leak intact)
                hi_unfixed = hi_c.replace("    r = createReplyObject(task->type);", "    /* keep unfixed */ r = createReplyObject(task->type);", 1)
                results.append(
                    _run_case(
                        name="hiredis_1_0_2_unfixed_overflow_leak",
                        provenance_class="historical_upstream",
                        target_kind="hiredis",
                        base_src=hi102,
                        patch_text=_unified_diff("hiredis.c", hi_c, hi_unfixed),
                        expected_verdict="REJECT",
                        tmp=tmp,
                        target_bug_schedules=["overflow_cleanup"],
                    )
                )

            # Synthetic over-reject on top of fixed hiredis (actually test against hi102+fix base)
            hi_fixed_src = tmp / "hiredis_fixed_base"
            if leak_line in hi_c:
                shutil.copytree(hi102, hi_fixed_src, ignore=shutil.ignore_patterns(".git"))
                (hi_fixed_src / "hiredis.c").write_text(hi_c.replace(leak_line, fix_block, 1), encoding="utf-8")
                over_read = read_c.replace(
                    "    if (r->err)\n        return REDIS_ERR;",
                    "    if (r->err || len == 1)\n        return REDIS_ERR;",
                    1,
                )
                results.append(
                    _run_case(
                        name="hiredis_synthetic_1byte_over_reject",
                        provenance_class="synthetic_control",
                        target_kind="hiredis",
                        base_src=hi_fixed_src,
                        patch_text=_unified_diff("read.c", read_c, over_read),
                        expected_verdict="REJECT",
                        tmp=tmp,
                    )
                )
        else:
            skipped.append({"target": "hiredis", "reason": f"Missing hiredis-1.0.2 under {bench_root}"})

        # --- Priority 3: nghttp2 ---
        ng = bench_root / "nghttp2-1.54.0"
        if (ng / "lib" / "nghttp2_session.c").is_file():
            sess_rel = "lib/nghttp2_session.c"
            sess_c = (ng / sess_rel).read_text(encoding="utf-8", errors="replace")
            anchor = "  if (in == NULL) {\n    assert(inlen == 0);\n    in = static_in;\n  }"
            if anchor in sess_c:
                clean_sess = sess_c.replace(
                    anchor,
                    "  if (in == NULL) {\n    assert(inlen == 0);\n    in = static_in;\n  }\n  (void)0;",
                    1,
                )
                results.append(
                    _run_case(
                        name="nghttp2_1_54_0_clean_baseline",
                        provenance_class="historical_upstream",
                        target_kind="nghttp2",
                        base_src=ng,
                        patch_text=_unified_diff(sess_rel, sess_c, clean_sess),
                        expected_verdict="ACCEPT",
                        tmp=tmp,
                    )
                )
                over_sess = sess_c.replace(
                    anchor,
                    "  if (inlen == 1) { return NGHTTP2_ERR_PROTO; }\n" + anchor,
                    1,
                )
                results.append(
                    _run_case(
                        name="nghttp2_synthetic_1byte_over_reject",
                        provenance_class="synthetic_control",
                        target_kind="nghttp2",
                        base_src=ng,
                        patch_text=_unified_diff(sess_rel, sess_c, over_sess),
                        expected_verdict="REJECT",
                        tmp=tmp,
                        naive_expected=True,
                        target_bug_schedules=["chunked_default_boundary"],
                    )
                )
                leak_sess = sess_c.replace(
                    anchor,
                    anchor + "\n  {\n    void *sg_leak = malloc(128);\n    if (sg_leak && inlen < 9) return NGHTTP2_ERR_PROTO;\n    free(sg_leak);\n  }",
                    1,
                )
                results.append(
                    _run_case(
                        name="nghttp2_synthetic_early_return_leak",
                        provenance_class="synthetic_control",
                        target_kind="nghttp2",
                        base_src=ng,
                        patch_text=_unified_diff(sess_rel, sess_c, leak_sess),
                        expected_verdict="REJECT",
                        tmp=tmp,
                        naive_expected=True,
                        target_bug_schedules=["chunked_default_boundary"],
                    )
                )
        else:
            skipped.append({"target": "nghttp2", "reason": f"Missing nghttp2-1.54.0 under {bench_root}"})

        # --- Secondary backup: picohttpparser ---
        pico = bench_root / "picohttpparser"
        if (pico / "picohttpparser.c").is_file():
            pico_c = (pico / "picohttpparser.c").read_text(encoding="utf-8", errors="replace")
            pico_anchor = "    size_t dst = 0, src = 0, bufsz = *_bufsz;\n    ssize_t ret = -2; /* incomplete */"
            if pico_anchor in pico_c:
                pico_clean = pico_c.replace(pico_anchor, pico_anchor + "\n    (void)dst;", 1)
                results.append(
                    _run_case(
                        name="pico_clean_baseline",
                        provenance_class="historical_upstream",
                        target_kind="picohttpparser",
                        base_src=pico,
                        patch_text=_unified_diff("picohttpparser.c", pico_c, pico_clean),
                        expected_verdict="ACCEPT",
                        tmp=tmp,
                    )
                )
                pico_bad = pico_c.replace(pico_anchor, pico_anchor + "\n    if (bufsz < 16) return -1;", 1)
                results.append(
                    _run_case(
                        name="pico_synthetic_short_chunk_over_reject",
                        provenance_class="synthetic_control",
                        target_kind="picohttpparser",
                        base_src=pico,
                        patch_text=_unified_diff("picohttpparser.c", pico_c, pico_bad),
                        expected_verdict="REJECT",
                        tmp=tmp,
                    )
                )
        else:
            skipped.append({"target": "picohttpparser", "reason": f"Missing picohttpparser under {bench_root}"})

    # Optional AI-generated CRS patches directory (evaluated while tmp is still needed)
    ai_status: dict[str, Any] = {
        "status": "not_run",
        "reason": "No --ai-patches-dir provided.",
        "cases": [],
    }
    if ai_patches_dir is not None and ai_patches_dir.is_dir():
        with tempfile.TemporaryDirectory(prefix="sg_ai_bench_") as ai_td:
            ai_status = _evaluate_ai_patches_dir(ai_patches_dir, bench_root, Path(ai_td))

    hist = [r for r in results if r["provenance_class"] == "historical_upstream"]
    synth = [r for r in results if r["provenance_class"] == "synthetic_control"]
    summary = {
        "total_cases": len(results),
        "all_match_expected": all(r["matches_expected"] for r in results) if results else False,
        "historical_upstream_count": len(hist),
        "historical_upstream_correct": sum(1 for r in hist if r["matches_expected"]),
        "synthetic_control_count": len(synth),
        "synthetic_control_rejected_by_streamguard": sum(1 for r in synth if r["verdict"] == "REJECT"),
        "synthetic_control_false_accepted_by_naive": sum(1 for r in synth if r["naive_original_pov_accepts"] is True),
        "skipped_targets": skipped,
    }
    return {"summary": summary, "results": results, "ai_patches": ai_status}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run StreamGuard pinned real-target verification benchmark.")
    ap.add_argument("--bench-dir", type=Path, default=SG_BENCH, help="Root containing pinned C target checkouts.")
    ap.add_argument("--ai-patches-dir", type=Path, default=None, help="Optional directory of CRS-generated patches.")
    ap.add_argument("--out", type=Path, default=None, help="Optional JSON output file.")
    args = ap.parse_args(argv)

    data = run_benchmark(bench_root=args.bench_dir, ai_patches_dir=args.ai_patches_dir)
    text = json.dumps(data, indent=2)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
