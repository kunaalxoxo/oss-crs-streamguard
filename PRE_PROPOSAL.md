Hi `@azchin`, I am Kunaal Lala (`kunaalxoxo`), a 3rd-year B.Sc. CS (Data Science & ML) student at NIAT x BITS Pilani applying for the OSS-CRS LFX Winter 2027 project.

**TL;DR & Ask:** I built and froze `crs-streamguard` (`verifier-v3-frozen`, `e5e77b5`) as a deterministic `bug-fixing` patch-verification CRS for incremental C parsers (`libexpat`, `hiredis`, `nghttp2`). It integrates end-to-end with `oss-crs` (`libCRS` `fetch`, `apply_patch_build`, `run_pov`, `apply_patch_test`, and SARIF 2.1.0 `bug-candidate` / `report` / `patch` submission), verifies real target-linked C builds under ASan+LSan+UBSan and incremental chunk schedules, reduces standalone AST leak flags across `5,741` real C functions from `60` to `10` (`5` TP / `5` FP), and has been evaluated on `14` real `crs-gemini-cli` (`gemini-2.5-flash`) patches (`11` pilot + `3` dev; `v3` pilot: `8 ACCEPT / 3 REJECT / 0 INCONCLUSIVE`). Our negative `5`-seed coverage finding (`-8.7%` to `-63.4%`) keeps seed amplification demoted to a stretch goal.

### Questions for `@azchin`

1. Given our `5`-seed measurement showing unconditional chunking hurts cold fuzzing coverage (`-8.7%` to `-63.4%`), should `crs-streamguard` remain scoped strictly as a **`bug-fixing` patch verifier** paired with `crs-claude-code` / `crs-vincent` (via `libCRS apply-patch-build` / `apply-patch-test`), keeping seed-schedule replay only as a stretch goal?
2. Our verifier now emits structured verification JSON reports via `DataType.REPORT` and SARIF 2.1.0 findings via `DataType.BUG_CANDIDATE` (`#310`), forwarding `DataType.PATCH` only on `ACCEPT`. Does this split fit the planned `bug-fixing` ensemble workflow?
3. Are **`libexpat`, `hiredis`, and `nghttp2`** a good 3-target core for the 12-week evaluation?
4. **Are LLM API credits / LiteLLM proxy keys provided for the LFX term** so I can run the `crs-claude-code` and `crs-vincent` baselines (and fresh `held_out_v3` runs) in Weeks 1-2?
5. **Could I get access to the 630-patch dataset** to evaluate false-accept and false-reject rates on diverse real AI-generated patches instead of relying on a single-model pilot?

---

### Prototype, OSS-CRS Runs & Upstream Contributions

Prototype repository: https://github.com/kunaalxoxo/oss-crs-streamguard (frozen verifier tag: `verifier-v3-frozen` at `e5e77b5`)

#### 1. Pinned Real-Target Verifier Benchmark (`streamguard/bench_real.py`, `11/11` expected verdicts)
StreamGuard compiles real unmodified and patched upstream C libraries (`xmlparse.c`, `hiredis.c`/`read.c`, `lib/nghttp2_*.c`, `picohttpparser.c`) in isolated temp trees and runs `streamguard_chunk.h` schedules + ASan/LSan/UBSan + AST diff regression:
- **`historical_upstream` (`5/5` correct):** Accepts `libexpat 2.4.8 -> 2.4.9` upstream fix, accepts `hiredis 1.0.2` CVE-2021-32765 `freeReplyObject(r)` fix while rejecting unfixed `hiredis 1.0.2` on real `createArrayObject` overflow LSan leak (`SG002`), and accepts clean baselines for `nghttp2 1.54.0` and `picohttpparser`.
- **`synthetic_control` (`6/6` rejected by StreamGuard; `6/6` accepted by one-shot baseline):** Rejects chunk-blind guards (`libexpat`), short-chunk over-rejection (`libexpat`, `hiredis`, `nghttp2`, `picohttpparser`), and synthetic early-return leaks (`nghttp2`, caught by both Stage B AST and Stage D/E dynamic schedules).
- **`ai_patches` (`dev` + `pilot` evaluated; `held_out_v3` `not_run`):** See Section 5 and [`docs/real_patch_pilot.md`](docs/real_patch_pilot.md).

#### 2. End-to-End `oss-crs` Containerized Verification (`mock-c-project`) & Upstream Contributions
Tested in WSL2 Ubuntu with Docker Desktop (`prepare -> build-target -> run --patch ... --pov-dir ... -> artifacts --json`):
- **Valid patch (`patch_0.diff`):** `sidecar` ran `patch_builds=1`, `patch_tests=1`, `pov_runs=2` (`before_rc=1`, `after_rc=0`, `binary_changed=true`), emitted `ACCEPT` verification report and submitted `1` accepted patch through `oss-crs-exchange`.
- **Leaky patch (`bad_leak.diff`, omits `free(buf)`):** `sidecar` ran `patch_builds=1`, `patch_tests=1`, `pov_runs=2` (`before_rc=1`, `after_rc=77` LeakSanitizer `16 byte(s)` direct leak), emitted `REJECT` verification report, submitted `0` accepted patches, and emitted `1` valid SARIF 2.1.0 `bug-candidate` (`SG002`).

**Two upstream `ossf/oss-crs` contributions from integration testing:**
1. **#730:** Reported PEP 668 `EXTERNALLY-MANAGED` install failure in `libCRS/install.sh` on Ubuntu 24.04 and missing `libclang-rt-dev` on focal base images.
2. **#731 / PR #732:** Fixed `libCRS register-submit-dir` dropping artifacts on `SIGTERM` / fast exit (`SubmitHelper` shutdown flush; review feedback addressed in commit `b9177da`, `34/34` `libCRS/tests` passing).

#### 3. AST Early-Return Leak Analyzer Precision Across `5,741` Functions
Upgraded `streamguard/ast_leak_check.py` (wrapper cleanup structural detection, `#ifdef`-aware static global collection, `goto` label cleanup tails, `if/else` branch join state, chained field assignment tracking, payload+destructor callback ownership transfer, and diff regression classification):
- Across `7` OSS codebases (`334` non-test `.c` files, `5,741` functions), total flags dropped from `60` to **`10`** (`0.17%` flag rate):
  - `libexpat 2.4.9` (`303` funcs): `0` findings
  - `hiredis 1.0.2` (`266` funcs): `2` findings (`hiredis.c:177` TP, `hiredis.c:829` TP)
  - `picohttpparser` (`28` funcs): `0` findings
  - `nghttp2` (`680` funcs): `0` findings
  - `c-ares` (`1,020` funcs): `0` findings
  - `zlib` (`354` funcs): `3` FPs (`contrib/testzlib/testzlib.c:274` x2, `gzlib.c:275`)
  - `curl` (`3,090` funcs): `5` findings (`3` real unfreed `cipher_suites` malloc paths in `vtls/rustls.c:614,626,634`; `2` FPs in `hash.c:145` and `vtls/gtls.c:222`).

#### 4. `5`-Seed Equal-Budget (`20s`) Generic-Corpus `libFuzzer` Comparison & Corpus Replay
Across `5` seeds (`-seed=1..5`, `20s`/run) with cold generic seeds (`expat`, `hiredis`) and upstream `nghttp2/fuzz/corpus`, **unconditional chunking, as implemented, hurts cold coverage** (`-8.7%` to `-63.4%` with non-overlapping ranges on `expat`/`nghttp2`), and `-runs=0` replay of each target's combined 5-seed one-shot corpus (`14,725` / `14,767` / `3,042` inputs) found `0` extra crashes. This empirical negative result directly motivates scoping StreamGuard as a deterministic patch-verification gate rather than an unconditional cold fuzzer.

#### 5. Real LLM Patch Evaluation (`crs-gemini-cli`, `gemini-2.5-flash`)
Full tables and logs audit: [`docs/real_patch_pilot.md`](docs/real_patch_pilot.md).

- **Dev set (`3` patches):** `hiredis-1.0.0` `ACCEPT (SG006=1)`, `hiredis-1.0.2` `ACCEPT`, `mock-c` `REJECT (SG007=1, pov_mock_c_huge_idx.pov)`.
- **Pilot set (`17` runs, `3` unrun due to daily RPD quota, `11` patches, `6` timeouts, `6` distinct diffs, `$0.987250`):**
  - `v1` (`7e93817`): `9 ACCEPT / 2 REJECT / 0 INCONCLUSIVE` (`SG006=5, SG007=2`).
  - `v2` (`489de78`, added benign valid-input seeds): `9 ACCEPT / 2 REJECT / 0 INCONCLUSIVE` (`SG006=8, SG007=2`).
  - `v3` (`e5e77b5`, `verifier-v3-frozen`, added `SG008`): **`8 ACCEPT / 3 REJECT / 0 INCONCLUSIVE`** (`SG006=5, SG007=2, SG008=3`).

| Pilot Target (`v3`) | Runs | Unrun | Patches | Timeouts | Distinct | ACCEPT | REJECT | SG006 | SG007 | Naive (Orig PoV) | Naive (All PoVs, 1-Shot) | Cost |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `mock-c` | 5 | 0 | 5 | 0 | 4 | 2 | 3 | 0 | 2 | 5 | 3 | `$0.447548` |
| `hiredis-1.0.0-b` | 5 | 0 | 5 | 0 | 1 | 5 | 0 | 5 | 0 | 5 | 5 | `$0.249230` |
| `hiredis-1.0.2-a` | 5 | 0 | 1 | 4 | 1 | 1 | 0 | 0 | 0 | 1 | 1 | `$0.227908` |
| `expat-2.4.8-a` | 2 | 3 | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | `$0.062564` |
| **Total** | **17** | **3** | **11** | **6** | **6** | **8** | **3** | **5** | **2** | **11** | **9** | **`$0.987250`** |

- **`ACCEPT` does not prove correctness:** It only means the patch passed StreamGuard's current deterministic checks.
- **Web search audit:** `tools.exclude` in Gemini CLI `0.38.1` did not block `WebSearchToolInvocation`. All `6` timed-out runs hit `6` to `8` search calls failing HTTP `429` on `gemini-3-flash-preview` until `480s` kill. All `11` patch-producing pilot runs logged `0` `WebSearchToolInvocation`, though `3` runs (`mock-c-r3`, `hiredis-1.0.2-a-r4`, dev `hiredis-102-a`) made `1` `200 OK` POST to `gemini-3-flash-preview` (payload unlogged; shared with loop-detection/edit-fixer/next-speaker-checker). Switching to a `tools.core` allowlist was verified in smoke run `smoke-t2-a-r1-f781a4` (`1` patch, `0` search tool calls, `0` search 429 loops).
- **Fresh `held_out_v3` batch:** Output directory reserved and guarded by `verifier-v3-frozen` in `scripts/run_ai_batch.sh`; **not run yet**.

---

### Tightened Scope, 12-Week Schedule & Limits

**Core targets (3):** `libexpat` (XML suspend/resume + buffer refill), `hiredis` (RESP framing + allocation error cleanup), `nghttp2` (HTTP/2 frame boundaries + `RST_STREAM`/`GOAWAY` state cleanup).
**Stretch goals:** Generalized target harness auto-synthesis for arbitrary C parsers, `picohttpparser` / `c-ares` / `curl`, and optional decoupled post-`crs-libfuzzer` seed-schedule replay.

- **Weeks 1-2 (Fresh Held-Out & Multi-Model Baseline Dataset):** Run the frozen `verifier-v3-frozen` `held_out_v3` batch (including `expat-2.4.8-a`), plus `crs-libfuzzer`, `crs-claude-code`, and `crs-vincent` via `oss-crs` on pinned CVEs across `libexpat`, `hiredis`, and `nghttp2` (and ingest the 630-patch dataset if available).
- **Weeks 3-4 (`expat` + `hiredis` Verifier Harness Auto-Wrapping):** Generalize `tree-sitter-c` discovery of incremental feed/reset/suspend entry points so StreamGuard can synthesize chunked verification harnesses across unseen OSS-Fuzz C harnesses without per-project glue code.
- **Weeks 5-6 (AST Precision Refinement & Ensemble Wiring):** Resolve remaining compound-condition allocation FPs (`gzlib.c:275`, `gtls.c:222`), tune diff regression classification against real AI patches, and wire `crs-streamguard` directly downstream of `crs-claude-code` / `crs-vincent` in `bug-fixing` compose files.
- **Weeks 7-8 (`nghttp2` Stateful Protocol Verification Expansion):** Expand HTTP/2 frame-split, trailer/continuation, and `RST_STREAM`/`GOAWAY` stateful equivalence checks (`CVE-2023-35945` class). **Explicit fallback:** if general `nghttp2` auto-wrapping slips, lock general harness synthesis to `libexpat` and `hiredis` while keeping `verify_nghttp2.c` scoped to pinned session tests.
- **Weeks 9-10 (Held-Out AI-Patch Evaluation):** Evaluate `crs-claude-code`/`crs-vincent` + `crs-streamguard` vs unmodified patchers under equal CPU/time/LLM budgets on held-out CVEs, reporting false-accept reduction, verifier false-reject rate, `INCONCLUSIVE` rate, and AST precision/recall.
- **Weeks 11-12 (Polish & Upstream Integration):** Finalize `oss-crs` registry manifests, multi-CRS compose templates, documentation, and upstream PR/report.

### Skipped / Limits
- **`v2` and `v3` are not independently validated:** `SG007` and `mock_c_huge_idx.pov` were created after seeing dev patch `mock-c/e9cf4fd4...`, and `SG008` (`v3`) was designed after seeing pilot patch `mock-c-r5`. Fresh `held_out_v3` runs have not been executed yet.
- **Single-model pilot only:** All `14` real patches come from `crs-gemini-cli` (`gemini-2.5-flash`) with only `6` distinct pilot diffs. `crs-claude-code`, `crs-vincent`, and the 630-patch dataset were **not run** (no Anthropic or OpenAI API keys configured).
- **`expat-2.4.8-a` produced `0` patches** (`2` timeouts, `3` unrun due to daily RPD quota exhaustion), so incremental chunk-boundary verification has no real-AI-patch data yet.
- Full containerized `oss-crs run` verification used `mock-c-project` (`apply_patch_build` + `run_pov` + `apply_patch_test` + SARIF exchange), while `libexpat`, `hiredis`, `nghttp2`, and `picohttpparser` real-library builds ran via local `verify_patch_local`.
- Automated OSS-Fuzz harness synthesis for arbitrary unseen C targets is not yet built (planned for Weeks 3-4); currently StreamGuard uses dedicated target harnesses for the 4 supported C parsers plus `libCRS` `run_pov` / `apply_patch_test` and `--harness-c` for arbitrary targets.
