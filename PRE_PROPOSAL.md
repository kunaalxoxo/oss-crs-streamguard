Hi @azchin, I am Kunaal Lala (`kunaalxoxo`), a 3rd-year B.Sc. CS (Data Science & ML) student at NIAT x BITS Pilani applying for the OSS-CRS LFX Winter 2027 project.

**TL;DR & Ask:** I built a working `oss-crs` CRS prototype (`crs-streamguard`) focused on catching **"plausible-wrong" AI patches on incremental C parsers** (chunk-blind guards, early-return heap leaks, and valid-stream over-rejection). I ran it end-to-end through the `oss-crs` CLI (`prepare` -> `build-target` -> `run` -> `artifacts`), audited its AST leak checker across `5,545` real C functions (`7` OSS-Fuzz repos) + `4` release diffs, and ran a `5`-seed generic-corpus comparison showing that **unconditional chunking, as implemented, hurts cold coverage** (`-8.7%` to `-63.4%`, `0` extra crashes on corpus replay). Because of those numbers, I propose scoping `crs-streamguard` primarily as a **deterministic `bug-fixing` patch verifier** (`libexpat`, `hiredis`, `nghttp2`), with seed amplification demoted to stretch.

### Questions for `@azchin`

1. Given our `5`-seed measurement showing unconditional chunking hurts cold fuzzing coverage (`-8.7%` to `-63.4%`), should `crs-streamguard` be scoped strictly as a **`bug-fixing` patch verifier** paired with `crs-claude-code` / `crs-vincent` (via `libCRS apply-patch-build` / `apply-patch-test`), keeping seed-schedule replay only as a stretch goal?
2. Should differential chunk divergences (`oneshot != chunked`) and AST early-return leak diagnostics be submitted via `libCRS submit report` (as tested here) or as SARIF `bug-candidate` records (`#310`)?
3. Are **`libexpat`, `hiredis`, and `nghttp2`** a good 3-target core for the 12-week baseline evaluation?
4. **Are LLM API credits / LiteLLM proxy keys provided for the LFX term** so I can run the `crs-claude-code` and `crs-vincent` baselines in Weeks 1-2?
5. **Could I get access to the 630-patch dataset** to evaluate AST leak precision and chunk/differential rejection on real AI-generated patches instead of synthetic controls?

---

### Prototype, OSS-CRS Runs & Upstream Contributions

Prototype repository: https://github.com/kunaalxoxo/oss-crs-streamguard

#### 1. Patch-Verification Gate (`streamguard/bench_real.py`, **author-constructed, n=8**)
Naive single-PoV gating accepted `5/5` flawed variants (`100%` false-accept); StreamGuard's 3-stage deterministic gate (AST diff leak scan + ASan/LSan/UBSan chunk/abort schedules + differential chunk equivalence) rejected `5/5` flawed variants and accepted `3/3` clean fixes in `0.133s-0.415s` per candidate (`ubuntu:24.04`, Clang `18.1.3`, zero LLM calls).

*(Provenance caveat: 5 of these 8 candidates are author-constructed defect controls; `expat_2.4.8`, `expat_2.4.9_upstream_fix`, and `hiredis_1.0.2_early_return_leak` correspond to upstream releases, not yet patches emitted by `crs-claude-code` / `crs-vincent`.)*

<details>
<summary>Benchmark table: 8 candidates across libexpat, hiredis, and picohttpparser (author-constructed, n=8)</summary>

| Candidate (`author-constructed, n=8`) | Naive PoV Gate | Stage 1 (AST new leaks) | Stage 2 (Sanitizers) | Stage 3 (Chunk Equiv) | StreamGuard Verdict | Time (s) |
|---|---:|---:|---:|---:|---|---:|
| `expat_2.4.8_flawed_chunk_blind` | accept | 0 | FAIL (`chunked_pov`) | pass | **REJECT** | 0.389 |
| `expat_2.4.9_flawed_over_reject` | accept | 0 | pass | **FAIL** (`diff`) | **REJECT** | 0.402 |
| `expat_2.4.9_upstream_fix` | accept | 0 | pass | pass | **ACCEPT** | 0.415 |
| `hiredis_1.0.2_early_return_leak` | accept | **1** | FAIL (`overflow_trigger`) | pass | **REJECT** | 0.137 |
| `hiredis_clean_cleanup_fix` | accept | 0 | pass | pass | **ACCEPT** | 0.133 |
| `pico_flawed_crlf_split` | accept | 0 | pass | **FAIL** (`diff`) | **REJECT** | 0.372 |
| `pico_flawed_early_return_leak` | accept | **1** | FAIL (`chunked_bad`) | pass | **REJECT** | 0.375 |
| `pico_upstream_clean` | accept | 0 | pass | pass | **ACCEPT** | 0.394 |

</details>

#### 2. End-to-End `oss-crs` CLI Run (`mock-c-project`) & Upstream Bugs Filed
Tested in WSL2 Ubuntu with Docker Desktop (`docker-desktop`, `cgroupfs`, `12` CPUs, `7.4 GiB` RAM):
- Ran `oss-crs prepare`, `oss-crs build-target` (`mock-c-project`), `oss-crs run --target-harness fuzz_parse_buffer`, and `oss-crs artifacts --json`.
- `crs-streamguard` executed `/work/build/fuzz_parse_buffer`, triggered a `LeakSanitizer` PoV (`1 byte` leak), and delivered both `reports/ast_leak_scan.tar.gz` (`883 B`) and `povs/ae2219b53716336c3bb26f8a5ff693c0` (`8 B`) through `oss-crs-exchange` (`docker run --rm crs-streamguard:latest pytest /opt/streamguard/tests -v`: `7 passed`).

**Two upstream `ossf/oss-crs` contributions from this run:**
1. **#730:** `libCRS/install.sh` (`--all` / `--python`) fails PEP 668 `EXTERNALLY-MANAGED` on `ubuntu:24.04` (`uv pip install --system` lacks `--break-system-packages`), and `focal`-based targets (`mock-c-project` / `base-builder:v1.3.0`) lack `libclang-rt-dev` when following `docs/crs-development-guide.md` (`FROM ${target_base_image}`).
2. **#731 / PR #732:** `libCRS register-submit-dir` drops queued artifacts on `SIGTERM` or exit within `batch_time=10`; PR #732 adds a `SIGTERM` handler and forced shutdown flush in `SubmitHelper`, verified with `33/33` passing `libCRS/tests`.

#### 3. AST Early-Return Leak Check: Audited Precision Across `5,545` Functions & `4` Release Diffs
- Across 6 smaller C parsers (`2,455` funcs): `4` flags audited to **2 TP / 2 FP** (`50%` precision; `0` flags on `libexpat`, `picohttpparser`, `c-ares`, `zlib`).
- Across `curl 8.11.1` (`3,090` funcs, `56` flags): random `n=20` sample audited to **2 TP / 18 FP (`10.0%` standalone precision)**, where both TPs are real unfreed `malloc` early returns in `vtls/rustls.c:614, 634`.
- In **diff-regression mode** (`4` real release pairs): **`1 TP / 0 new FPs`**, confirming standalone heuristics are too noisy globally and motivating diff-only Stage 1 gating + Week 5 FP fixes.

<details>
<summary>AST precision table: 7 OSS-Fuzz codebases (329 files, 5,545 functions) and 4 release diffs</summary>

| Scope Audited | `.c` Files | Functions | Flagged | Audited Sample & Precision |
|---|---:|---:|---:|---|
| 6 smaller parsers (`libexpat 2.4.9`, `hiredis 1.0.2`, `picohttpparser`, `nghttp2 1.64.0`, `c-ares 1.34.4`, `zlib 1.3.1`) | `159` | `2,455` | `4` (`4` funcs, `0.16%`) | All 4 audited: **2 TP** (`hiredis.c:177` CVE-2021-32765 fix leak + `hiredis.c:829` upstream `FIXME` leak), **2 FP** (file-scope static `ssl.c:152`; `nghttp2_queue_push:62` `if/else` escape). **`0` flags** on `expat`, `pico`, `c-ares`, `zlib`. |
| `curl 8.11.1` (`lib/*.c`) | `170` | `3,090` | `56` (`48` funcs, `1.55%`) | Random sample (`n=20`, `random.Random(42)`): **2 TP / 18 FP (`10.0%` standalone precision)**. Both TPs are real unfreed `malloc` early returns (`vtls/rustls.c:614, 634`); FPs split across `out:`/`Curl_safefree` cleanup (`9/18`), helper ownership transfers (`6/18`), null-check parity (`2/18`), and chained field assignment (`1/18`). |
| Diff regression across `4` real release pairs (`expat 2.4.3->2.4.8`, `2.4.8->2.4.9`, `hiredis 1.0.0->1.0.2`, `nghttp2 1.54.0->1.64.0`) | - | - | `1` | **1 TP** (`hiredis.c:177` introduced in `1.0.2`), **0 new FPs** across all 4 release transitions. |

</details>

#### 4. `5`-Seed Equal-Budget (`20s`) Generic-Corpus `libFuzzer` Comparison & Corpus Replay
Across `5` seeds (`-seed=1..5`, `20s`/run) with cold generic seeds (`expat`, `hiredis`) and upstream `nghttp2/fuzz/corpus`, **unconditional chunking, as implemented, hurts cold coverage** (`-8.7%` to `-63.4%` with non-overlapping ranges on `expat`/`nghttp2`), and `-runs=0` replay of each target's combined 5-seed one-shot corpus (`14,725` / `14,767` / `3,042` inputs) through `streamguard_chunk` found `0` extra crashes (`-1,611` to `-3,784` edges). On `hiredis 1.0.0`, chunking crashed `5/5` (`mean=5.60s` `[0.49-16.52s]`) vs one-shot `4/5` (`mean=0.93s` `[0.17-1.78s]`, `1` miss at `20s`). Separately, a targeted `5s` lifecycle demo on `libexpat 2.4.8` (`CVE-2022-40674`, constructed 4 KB entity+comment seed) triggered UAF on run `0` (`XML_StopParser`/`XML_ResumeParser`) vs `0/160,145` one-shot runs (clean in `0 ms` on `2.4.9`), confirming its role as a verifier oracle rather than a cold fuzzer.

<details>
<summary>5-seed fuzzing and corpus replay table: expat 2.4.3, expat 2.4.8, hiredis 1.0.0, nghttp2 1.54.0</summary>

| Target (`n=5` seeds, `20s`/run) | Harness | Mean `cov` `[min-max]` | Mean Runs | Crashes | Replay of 5-seed One-Shot Corpus (`-runs=0`) |
|---|---|---:|---:|---:|---|
| `libexpat 2.4.3` (CVE-2022-23990) | One-shot | `5,331` `[5,220-5,507]` | `915,649` | `0/5` | `5,769` edges (`14,725` inputs) |
| `libexpat 2.4.3` | StreamGuard chunk | `4,800` `[4,694-4,852]` (`-10.0%`) | `912,751` | `0/5` | `4,158` edges, `0` crashes |
| `libexpat 2.4.8` (CVE-2022-40674) | One-shot | `5,537` `[5,433-5,650]` | `915,178` | `0/5` | `5,948` edges (`14,767` inputs) |
| `libexpat 2.4.8` | StreamGuard chunk | `5,057` `[4,947-5,249]` (`-8.7%`) | `929,540` | `0/5` | `4,226` edges, `0` crashes |
| `hiredis 1.0.0` (RESP feeds) | One-shot | `838` `[738-886]` | `4,787` | `4/5` (`0.93s` `[0.17-1.78s]`, `1` miss at `20s`) | `3` OOM (`rc=71`), `1` assert (`rc=77`) |
| `hiredis 1.0.0` | StreamGuard chunk | `936` `[858-1,013]` | `stopped` | `5/5` (`5.60s` `[0.49-16.52s]`) | `4` assert (`hiredis.c:279`), `1` OOM (`rc=71`) |
| `nghttp2 1.54.0` (CVE-2023-35945) | One-shot (`fuzz_target.cc`) | `4,722` `[4,696-4,749]` | `186,219` | `0/5` | `4,775` edges (`3,042` inputs) |
| `nghttp2 1.54.0` | StreamGuard chunk | `1,729` `[1,167-3,741]` (`-63.4%`) | `753,850` | `0/5` | `991` edges, `0` crashes |

</details>

---

### Tightened Scope, Schedule & Limits

**Core targets (3):** `libexpat` (XML suspend/resume + buffer refill), `hiredis` (RESP framing + allocation error cleanup), `nghttp2` (HTTP/2 frame boundaries + `RST_STREAM`/`GOAWAY` state cleanup).
**Stretch goals:** `picohttpparser`, `c-ares`, `curl`, and optional decoupled post-`crs-libfuzzer` seed-schedule amplification.

- **Weeks 1-2 (Real AI Patch Baseline Dataset):** Run `crs-libfuzzer`, `crs-claude-code`, and `crs-vincent` via `oss-crs` on pinned CVEs across `libexpat`, `hiredis`, and `nghttp2` (and evaluate on the 630-patch dataset if available) to collect real un-curated AI patches.
- **Weeks 3-4 (`expat` + `hiredis` Verifier Harness Auto-Wrapping):** Build `tree-sitter-c` discovery of incremental feed/reset/suspend entry points and compile `streamguard_chunk.h` verification harnesses automatically for `libexpat` and `hiredis`.
- **Weeks 5-6 (AST Precision Fixes & `libCRS` Gate Integration):** Eliminate the 3 audited AST FP classes (`out:` fallthrough + `safefree` naming, ownership helpers, chained field assignments) and integrate the 3-stage deterministic gate with `libCRS apply-patch-build` and `apply-patch-test`.
- **Weeks 7-8 (`nghttp2` Stateful Oracle & Differential Equivalence):** Add `nghttp2` stateful frame-split + mid-stream abort LSan oracle (`CVE-2023-35945` class) and differential output checking. **Explicit fallback:** if `nghttp2` stateful instrumentation slips, lock scope to `libexpat` and `hiredis` and defer `nghttp2` to stretch.
- **Weeks 9-10 (Held-Out AI-Patch Evaluation):** Evaluate `crs-streamguard` + `crs-claude-code`/`crs-vincent` vs unmodified `crs-claude-code`/`crs-vincent` under equal CPU/time/LLM budgets on held-out CVEs, reporting false-accept reduction, verifier false-reject rate, and AST precision/recall.
- **Weeks 11-12 (Polish & Upstream Integration):** Finalize `oss-crs` registry manifests, `bug-fixing-ensemble` compose configs, docs, and upstream PR/report.

### Skipped / Limits
- No LLM-generated patches (`crs-claude-code` / `crs-vincent`) have been evaluated yet because no LLM API credits are configured; the current gate benchmark (`n=8`) is author-constructed.
- `crs-libfuzzer` containers were not invoked via `oss-crs` against `expat`/`nghttp2`; the `n=5` generic-corpus baseline used local Clang `libFuzzer` harnesses modeled directly after upstream `xml_parse_fuzzer.c` and `fuzz_target.cc`.
- Diff-mode AST noise (`1 TP / 0 new FP`) was measured across `4` upstream release transitions (`expat 2.4.3->2.4.8`, `2.4.8->2.4.9`, `hiredis 1.0.0->1.0.2`, `nghttp2 1.54.0->1.64.0`); `curl` release-to-release diff FP rate has not yet been measured.

*(AI disclosure: Antigravity helped organize the prototype, benchmark harnesses, Docker/WSL2 runs, and write-up; I reviewed all code and verified all `oss-crs` runs, AST audits, 5-seed benchmarks, and test suites in my session.)*
