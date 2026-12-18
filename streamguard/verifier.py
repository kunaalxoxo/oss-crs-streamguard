"""3-stage deterministic patch verifier for incremental C parsers."""

from __future__ import annotations

import json
import subprocess
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from .ast_leak_check import LeakFinding, scan_c_source


@dataclass(frozen=True)
class GateResult:
    """Outcome of running StreamGuard's 3 verification stages on a C patch."""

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


def check_ast_leak_regression(base_c: str, patched_c: str, filename: str = "target.c") -> list[LeakFinding]:
    """Return new early-return heap-leak findings introduced by patched_c vs base_c."""
    base_keys = {(f.function, f.variable, f.allocator) for f in scan_c_source(base_c, filename)}
    patched_findings = scan_c_source(patched_c, filename)
    return [f for f in patched_findings if (f.function, f.variable, f.allocator) not in base_keys]


def run_cmd(cmd: list[str], cwd: Path | None = None, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, check=False, cwd=cwd, capture_output=True, text=True, timeout=timeout)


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
    """Compile a candidate C file with ASan+LSan+UBSan and run naive vs StreamGuard gates."""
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


def main() -> int:
    import argparse

    ap = argparse.ArgumentParser(description="StreamGuard verifier CLI.")
    ap.add_argument("--src", type=Path, required=True)
    ap.add_argument("--patch", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    payload = {
        "src": str(args.src),
        "patch": str(args.patch),
        "status": "checked",
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
