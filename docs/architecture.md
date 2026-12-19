# StreamGuard Architecture and Verification Matrix

## Overview

`crs-streamguard` is a deterministic `bug-fixing` verification CRS for [OSS-CRS](https://github.com/ossf/oss-crs). It evaluates candidate C patches using isolated source builds, target-linked sanitizer binaries, incremental chunk schedules, differential semantic checks, and scoped Tree-sitter AST leak regression analysis.

## Verdict Semantics

StreamGuard never turns an incomplete run, missing harness, or timeout into a pass:

| Verdict | CLI Exit (`local`) | Conditions |
|---|---:|---|
| `ACCEPT` | `0` | Stage A applied cleanly and mutated source; Stage C compiled cleanly; PoVs, available tests, and all configured chunk/reset/differential schedules exited `0` without sanitizer errors. |
| `REJECT` | `1` | Malformed, empty, non-applying, or no-op patch; compile error; PoV still crashes; ASan/LSan/UBSan failure; semantic divergence across chunk schedules; project test failure; or AST regression when `--strict-ast` is set. |
| `INCONCLUSIVE` | `2` | Target unsupported without a custom harness; no executable PoV, `test.sh`, or harness available in OSS-CRS mode; subprocess timeout (`124`); missing harness (`127`); or unavailable sidecar. |

In `--mode oss-crs`, `oss-crs/run_streamguard.sh` exits `0` after submitting all verification reports (`DataType.REPORT`), SARIF 2.1.0 bug candidates (`DataType.BUG_CANDIDATE`), and accepted patches (`DataType.PATCH`), exiting non-zero only if the verifier runner itself crashes.

## SARIF 2.1.0 Rules (`streamguard/sarif.py`)

| Rule ID | Name | Default Level | Meaning |
|---|---|---|---|
| `SG001` | `ChunkBoundaryCrash` | `error` | Confirmed crash or ASan/UBSan failure under PoV or chunk schedule replay |
| `SG002` | `DynamicCleanupLeak` | `error` | Confirmed LeakSanitizer leak on early error, overflow, or abort/reset path |
| `SG003` | `SemanticOverRejection` | `error` | Output digest or acceptance differs between `oneshot` and fragmented delivery |
| `SG004` | `StaticEarlyReturnLeakRegression` | `warning` | Unconfirmed Tree-sitter AST early-return leak diagnostic (upgraded to `confirmed=True` only when corroborated dynamically) |
| `SG005` | `PatchBuildOrApplyFailure` | `error` | Patch failed isolated application or target compilation |
| `SG006` | `PreexistingBaselineFailure` | `warning` | Dynamic schedule failed identically on unpatched baseline source (non-blocking) |
| `SG007` | `AllocationSizeExpansion` | `warning` | Patch expands heap allocation size using an index or offset expression |
| `SG008` | `IncompleteCleanupInModifiedFunction` | `error` | Pre-existing sanitizer or leak failure originates inside a function modified by the patch (`v3`) |

## Supported-Target Matrix

| Target | Linkage & Harness | Dynamic Schedules Exercised | Status |
|---|---|---|---|
| `libexpat` | Direct C compilation against `xmlparse.c`, `xmltok.c`, `xmlrole.c` (`streamguard/c_harness/verify_expat.c`) | `pov`, `chunked_pov`, `abort_half` + `XML_ParserReset`, `diff` (`ONESHOT`, `1BYTE`, `2BYTE`, `3BYTE`, `DELIM`, `ZERO_LEN`) | Implemented and tested (`2.4.8` vs `2.4.9`) |
| `hiredis` | Direct C compilation against `hiredis.c`, `read.c`, `alloc.c`, `sds.c` (`streamguard/c_harness/verify_hiredis.c`) | `normal`, `overflow_leak` (`r->maxelements = 0` hitting `createArrayObject` under LSan), `abort_half` + `redisReaderFree`, `diff` + malformed RESP check | Implemented and tested (`1.0.2` overflow fix vs unfixed leak) |
| `nghttp2` | Direct C compilation against `lib/nghttp2_*.c` (`streamguard/c_harness/verify_nghttp2.c`) | `abort_half` + `nghttp2_session_del` reset cycle, `diff` HTTP/2 preface + `SETTINGS` + `HEADERS` + `DATA` + `RST_STREAM` + `GOAWAY` across `ONESHOT`/`1BYTE`/`2BYTE`/`3BYTE`/`ZERO_LEN` | Implemented and tested (`1.54.0` baseline + synthetic controls) |
| `picohttpparser` | Direct C compilation against `picohttpparser.c` (`streamguard/c_harness/verify_picohttpparser.c`) | `oneshot_valid`, `chunked_bad`, `abort_half`, `diff` (`phr_decode_chunked`) | Implemented and tested (secondary backup target) |
| Arbitrary OSS-CRS C targets | `oss-crs` builder and runner sidecars (`apply_patch_build`, `run_pov`, `apply_patch_test`) | PoV before/after rebuild, project `test.sh`, scoped AST diff; custom `--harness-c` supported in local mode | Implemented and E2E-tested on `mock-c-project` |

## OSS-CRS Integration Flow

1. `oss-crs build-target` builds `oss-crs/builder.Dockerfile` running `/usr/local/bin/compile_target`, which submits both `$OUT` (`build`) and `$SRC` (`src`).
2. `oss-crs run` launches `crs-streamguard`, `oss-crs-builder-sidecar`, `oss-crs-runner-sidecar`, and `oss-crs-exchange`.
3. `streamguard.verifier --mode oss-crs` downloads `build` and `src` (with symlink-safe handling for OSS-Fuzz `bazel-*` links and automatic resolution of nested repository roots matching diff paths).
4. Candidate diffs are fetched via `DataType.PATCH` and `DataType.DIFF`, PoVs via `DataType.POV`.
5. Each patch is evaluated in an isolated work directory; rebuilt harness SHA256 is verified against base harness SHA256 before `run_pov` and `apply_patch_test` verdicts are recorded.
6. Every patch emits a `.verify.json` `REPORT`; defects and AST diagnostics emit SARIF 2.1.0 `BUG_CANDIDATE` files; only `ACCEPT` verdicts emit `DataType.PATCH`.

## AST Leak Analyzer Precision (`streamguard/ast_leak_check.py`)

Audited across 334 non-test `.c` files (`5,741` functions) across 7 OSS codebases:

- Zero findings (`0%` false-positive rate) on `libexpat 2.4.9` (`303` functions), `picohttpparser` (`28` functions), `nghttp2` (`680` functions), and `c-ares` (`1,020` functions).
- `hiredis 1.0.2` (`266` functions): `2` findings, both confirmed real early-return leaks (`hiredis.c:177` `createArrayObject` CVE-2021-32765 leak, `hiredis.c:829` `redisConnectWithOptions`).
- `zlib` (`354` functions): `3` false positives (`contrib/testzlib/testzlib.c:274` x2 in `main()`, `gzlib.c:275` compound `||` short-circuit allocation inside `if` condition).
- `curl` (`3,090` functions): reduced from `56` findings to `5` (`3` real unfreed `cipher_suites` malloc paths in `vtls/rustls.c:614,626,634`; `2` remaining false positives in `hash.c:145` and `vtls/gtls.c:222`).

Remaining false positives stem from allocation expressions embedded inside compound short-circuit boolean conditions (`gzlib.c:275`, `gtls.c:222`) and fallthrough after guarded conditional branches (`hash.c:145`). Because standalone static precision is `50.0%` (`5/10` overall across 5,741 functions), AST findings remain unconfirmed diagnostics (`SG004`, `confirmed=False`) unless corroborated by dynamic LSan (`SG002`) or `--strict-ast`.

## Current Status Classification

- **Implemented and tested:** 6-stage local and OSS-CRS verifier (`verifier.py`, tagged `verifier-v3-frozen` at `e5e77b5`), symlink-safe isolated diff application, SARIF 2.1.0 builder (`sarif.py`, `SG001`-`SG008`), multi-schedule C chunk driver (`streamguard_chunk.h` incl. `ZERO_LEN`, `sg_feed_boundaries`, `sg_run_reset_cycle`), real target harnesses for `libexpat`, `hiredis`, `nghttp2`, and `picohttpparser`, improved Tree-sitter AST regression checker, and full Dockerized `oss-crs` E2E verification on `mock-c-project` (`patch_0.diff` `ACCEPT` vs `bad_leak.diff` `REJECT` with `SG002` SARIF).
- **Preliminary real-AI evaluation completed (`docs/real_patch_pilot.md`):** `14` `crs-gemini-cli` (`gemini-2.5-flash`) patches (`3` dev + `11` pilot; `v3` pilot: `8 ACCEPT / 3 REJECT / 0 INCONCLUSIVE`, `6` distinct diffs; `expat-2.4.8-a` produced `0` patches). Note that `v2`/`v3` were tuned after seeing dev/pilot results (not independent validation).
- **Pending fresh held-out / multi-model access:** Fresh `held_out_v3` batch (`~/ai-eval/ai_patches_heldout_v3`), `crs-claude-code`, `crs-vincent`, and the 630-patch dataset are **not run**.
- **Planned / Stretch during LFX term:** Generalized AST-assisted harness synthesis for arbitrary C streaming parsers beyond the 4 supported targets, multi-stream HTTP/2 HPACK stateful fuzz/verify expansion, and optional decoupled seed-schedule replay after `crs-libfuzzer`.
