# crs-streamguard

**Deterministic patch-verification CRS for incremental C parsers.**

Designed for [OSS-CRS](https://github.com/ossf/oss-crs) (`bug-fixing`).

## What Problem It Solves

1. **Chunk-boundary regressions:** Patches that stop a crash when a PoV arrives in one contiguous buffer (`isFinal = 1`) often fail when the exact same input is split across streaming fragments, suspend/resume boundaries, or zero-length feeds.
2. **Incomplete cleanup on error or abort:** Patches adding early error returns or allocation overflow guards often leak heap state (`LeakSanitizer` direct leaks) when a stream aborts mid-parse or resets.
3. **Semantic over-rejection:** Over-defensive guards can reject small or split valid streams (`1byte`, `2byte`, `3byte`, delimiter-split, `zero_len`), breaking streaming API equivalence with `oneshot` delivery.

## Architecture (6 Stages)

`streamguard/verifier.py` implements two execution modes backed by a shared deterministic verdict engine (`ACCEPT`, `REJECT`, `INCONCLUSIVE`):

- **Stage A (Patch Validation & Isolated Apply):** Validates unified diff syntax, preserves the immutable base tree, copies source safely (preserving symlinks without failing on dangling OSS-Fuzz links), applies via `git apply` / `patch -p1`, refuses no-op patches, and records SHA256 provenance digests.
- **Stage B (Static AST Diff Regression):** Uses `tree-sitter-c` (`streamguard/ast_leak_check.py`) scoped to modified C functions to flag newly introduced early-return leak candidates (`SG004`, unconfirmed diagnostic unless backed by dynamic LSan or `--strict-ast`).
- **Stage C (Isolated Build & Sanitizer Replay):** In `--mode oss-crs`, invokes `libCRS` `apply_patch_build`, `run_pov` (before and after rebuild), and `apply_patch_test` (`default-build` sidecars). In `--mode local`, compiles real target-linked C harnesses under ASan + LSan + UBSan.
- **Stage D (Incremental Chunk & Reset Schedules):** Drives `streamguard_chunk.h` schedules (`ONESHOT`, `1BYTE`, `2BYTE`, `3BYTE`, `DELIM`, `ZERO_LEN`, `ABORT_HALF`, and `sg_run_reset_cycle`) against real target libraries.
- **Stage E (Differential Semantic Equivalence):** Checks identical decoded digests and callback/reply counts between contiguous (`ONESHOT`) and chunked feeds (`SG003`).
- **Stage F (Provenance, Verdict & SARIF 2.1.0 Reporting):** Emits structured JSON reports and `libCRS`-validated SARIF 2.1.0 `bug-candidate` records (`streamguard/sarif.py`), submitting `DataType.PATCH` only when Stage F returns `ACCEPT`.

## Key Files

- `streamguard/verifier.py`: 6-stage verification engine (`verify_patch_local` and `run_oss_crs_verification`)
- `streamguard/ast_leak_check.py`: Tree-sitter C static early-return leak analyzer and diff classifier
- `streamguard/sarif.py`: SARIF 2.1.0 report builder (`SG001`-`SG008`) matching `libCRS.sarif`
- `streamguard/c_harness/`: `streamguard_chunk.h`, `verify_expat.c`, `verify_hiredis.c`, `verify_nghttp2.c`, `verify_picohttpparser.c`
- `streamguard/bench_real.py`: Reproducible benchmark separating `historical_upstream`, `synthetic_control`, and `ai_patches` provenance
- `oss-crs/`: `crs.yaml`, `builder.Dockerfile`, `compile_target`, `streamguard.Dockerfile`, `run_streamguard.sh`
- `docs/architecture.md`: Detailed design, supported-target matrix, and reproduction commands
- `docs/real_patch_pilot.md`: Real `crs-gemini-cli` (`gemini-2.5-flash`) dev and pilot evaluation (`v1`/`v2`/`v3`), web search audit, and limits
- `PRE_PROPOSAL.md`: OSS-CRS LFX Winter 2027 pre-proposal (frozen verifier tag `verifier-v3-frozen` at `e5e77b5`)

## Real LLM Patch Evaluation (`verifier-v3-frozen`)

Evaluated `14` real `crs-gemini-cli` (`gemini-2.5-flash`) patches across dev (`3` patches: `2 ACCEPT / 1 REJECT`) and pilot (`17` runs, `3` unrun due to RPD quota, `11` patches, `6` timeouts, `6` distinct diffs: `8 ACCEPT / 3 REJECT / 0 INCONCLUSIVE` under `v3`). See [`docs/real_patch_pilot.md`](docs/real_patch_pilot.md) for full `v1`/`v2`/`v3` tables, web search audit, and caveats: `v2`/`v3` (`SG008`) were designed after inspecting pilot/dev patches (not independent validation), `expat-2.4.8-a` produced `0` patches, `held_out_v3` is not run yet, and `ACCEPT` does not prove patch correctness.

## Quick Verification

```bash
# Run full unit, failure-mode, SARIF, and (when SG_BENCH is present) real-target tests
pytest tests/ -v

# Run real-target benchmark against pinned C parser checkouts (default ~/sg-bench)
python3 -m streamguard.bench_real --bench-dir ~/sg-bench

# Local single-patch verification CLI
python3 -m streamguard.verifier --mode local --src /path/to/repo --patch fix.diff --out report.json --sarif-out report.sarif.json

# OSS-CRS containerized lifecycle (requires oss-crs CLI + Docker)
oss-crs prepare --compose-file compose.yaml --work-dir /tmp/work
oss-crs build-target --compose-file compose.yaml --work-dir /tmp/work --fuzz-proj-path ./proj --target-source-path ./src --incremental-build --build-id sg-build
oss-crs run --compose-file compose.yaml --work-dir /tmp/work --fuzz-proj-path ./proj --target-source-path ./src --target-harness fuzz_parse_buffer --patch fix.diff --pov-dir ./povs --incremental-build --build-id sg-build --run-id sg-run
```
