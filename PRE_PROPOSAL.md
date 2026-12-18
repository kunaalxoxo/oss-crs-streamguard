Hi @azchin, I am Kunaal Lala (`kunaalxoxo`), a 3rd-year B.Sc. CS (Data Science & ML) student at NIAT x BITS Pilani applying for the OSS-CRS LFX Winter 2027 project.

**TL;DR & Ask:** I built a working CRS prototype (`crs-streamguard`), ran it end-to-end through the `oss-crs` CLI (`prepare` -> `build-target` -> `run` -> `artifacts`) on `mock-c-project`, audited its static leak checker over `5,545` real C functions (`7` OSS-Fuzz repos), and ran an equal-budget generic-corpus `libFuzzer` test across pinned releases of `libexpat`, `hiredis`, and `nghttp2`. Cold generic-corpus testing showed unconditional chunking costs `7%-24%` edge coverage vs one-shot `libFuzzer`, so I want feedback on scoping `crs-streamguard` as a **deterministic `bug-fixing` patch verifier + post-`crs-libfuzzer` seed-schedule amplifier** across **3 core targets (`libexpat`, `hiredis`, `nghttp2`)**.

### Questions for `@azchin`

1. Given our `20s` equal-budget result where unconditional chunk-splitting reduced edge coverage (`-7%` on `libexpat`, `-24%` on `nghttp2`), should `crs-streamguard` focus primarily as a **`bug-fixing` patch verifier** (paired with `crs-claude-code` / `crs-vincent` using `libCRS apply-patch-build` / `apply-patch-test`) plus a **`FETCH_DIR/seeds` schedule amplifier** downstream of `crs-libfuzzer`, rather than competing as a standalone high-throughput fuzzer?
2. Should non-crashing differential divergences (`oneshot != chunked`) and AST early-return leak diagnostics be submitted via `libCRS submit report` (as tested here) or as SARIF `bug-candidate` records (`#310`)?
3. Are **`libexpat`, `hiredis`, and `nghttp2`** a good 3-target core for the 12-week baseline evaluation, or would you swap any of them for another C target in OSS-CRS?

---

### Prototype & Empirical Measurements

Prototype repository: https://github.com/kunaalxoxo/oss-crs-streamguard

#### 1. End-to-End `oss-crs` CLI Verification (`mock-c-project`)
Tested in WSL2 Ubuntu against Docker Desktop (`docker-desktop`, `cgroupfs`, `12 CPUs`, `7.4 GiB` RAM):
- `oss-crs prepare --compose-file example/compose.yaml`: built `oss-crs-infra`, `mcp-servers`, and `crs-streamguard` (`ubuntu:24.04`, Clang `18.1.3`, Python `3.12.3`, `libCRS 0.1.0`, `tree-sitter-c 0.24.2`).
- `oss-crs build-target --fuzz-proj-path .../mock-c-project`: compiled `mock-c` via `builder.Dockerfile` (`base-builder:v1.3.0`) and built `oss-crs-runner:crs-streamguard-streamguard-252ae9f25540`.
- `oss-crs run --target-harness fuzz_parse_buffer`: ran `crs-streamguard`, `oss-crs-exchange`, `builder-sidecar`, and `runner-sidecar`; scanned `/work/src`, executed `/work/build/fuzz_parse_buffer`, triggered a `LeakSanitizer` PoV (`1 byte` leak), and delivered both `reports/ast_leak_scan.tar.gz` (`883 B`) and PoV `ae2219b53716336c3bb26f8a5ff693c0` (`8 B`) into `EXCHANGE_DIR`.
- `oss-crs artifacts --json`: resolved submitted `report` and `pov` paths cleanly (`docker run --rm crs-streamguard:latest pytest /opt/streamguard/tests -v`: `7 passed`).

*(Real `oss-crs` integration issues found and fixed during testing: `mock-c`'s Ubuntu 20.04 `focal` base image lacked `libclang-rt-dev` and Python >= 3.10, fixed by building the runner `FROM ubuntu:24.04` like `builder-sidecar-lite`; and `libCRS register-submit-dir` batches every `10s`, fixed in `run_streamguard.sh` by explicitly calling `libCRS submit pov` on generated artifacts before container exit.)*

#### 2. Equal-Budget (`20s`) Generic-Corpus Fuzzing Comparison & Lifecycle Blind-Spot Demo
To avoid hindsight-only claims, I ran equal `20s` `-max_total_time=20` generic-corpus `libFuzzer` comparisons (`-fsanitize=fuzzer,address,undefined`, minimal syntax seeds for `expat`/`hiredis` and upstream `nghttp2/fuzz/corpus` for HTTP/2) on one-shot harnesses (`xml_parse_fuzzer.c` / `fuzz_target.cc` style) vs `streamguard_chunk.h`:

| Target & Pinned Version (Generic Seeds, 20s Budget) | Harness | Executions | Edge `cov` | Outcome |
|---|---|---:|---:|---|
| `libexpat 2.4.3` (CVE-2022-23990, 3 minimal XML seeds) | One-shot | `877,379` | `5,285` | 0 crashes (`21.1s`) |
| `libexpat 2.4.3` | StreamGuard chunk | `897,779` | `4,901` | 0 crashes (`21.1s`) |
| `libexpat 2.4.8` (CVE-2022-40674, 3 minimal XML seeds) | One-shot | `1,281,144` | `5,495` | 0 crashes (`21.1s`) |
| `libexpat 2.4.8` | StreamGuard chunk | `871,977` | `5,044` | 0 crashes (`21.1s`) |
| `hiredis 1.0.0` (4 minimal RESP seeds) | One-shot | crash at `3.44s` | `953` | Assert `createBoolObject` (`hiredis.c:279`) |
| `hiredis 1.0.0` | StreamGuard chunk | crash at `6.37s` | `939` | Assert `createBoolObject` (`hiredis.c:279`) |
| `nghttp2 1.54.0` (CVE-2023-35945, upstream `fuzz/corpus`) | One-shot (`fuzz_target.cc`) | `265,869` | `4,750` | 0 crashes (`21.1s`) |
| `nghttp2 1.54.0` | StreamGuard chunk | `735,034` | `3,612` | 0 crashes (`21.1s`) |

**Honest takeaway:** Neither harness hit the `expat` or `nghttp2` CVEs from cold generic seeds in `20s`, and unconditional per-input chunk-splitting cost `7%-24%` edge coverage vs one-shot fuzzing. Separately, to demonstrate the **API lifecycle blind spot** (`CVE-2022-40674`), feeding a constructed 4 KB entity+comment seed (`seed_entity_4k.bin`) for `5s` produced `0` crashes in `160,145` one-shot runs inside Docker (`Clang 18.1.3`) vs an immediate UAF on run `0` (`sg_crash-fae3e64d...`; `doContent` `xmlparse.c:3020` in WSL2 Clang `21.1.8`) when chunked + `XML_StopParser(XML_TRUE)` / `XML_ResumeParser` were enabled (cleanly fixed on `libexpat 2.4.9`, `0 ms`). That directly motivates using StreamGuard to amplify `crs-libfuzzer` seeds rather than replacing one-shot fuzzers on cold throughput.

#### 3. AST Early-Return Leak Check: False-Positive Audit Across `5,545` Functions (`7` OSS-Fuzz Projects)
Ran `streamguard/ast_leak_check.py` over production `.c` sources across 7 pinned C projects (`329` `.c` files, `5,545` functions, `4.41s` total):

| Project (Version) | `.c` Files | Functions | Raw Findings | Flagged Functions | Rate (%) | Audited Notes (TP / FP) |
|---|---:|---:|---:|---:|---:|---|
| `libexpat` (`2.4.9`) | `5` | `303` | `0` | `0` | `0.00%` | 0 FP |
| `hiredis` (`1.0.2`) | `20` | `272` | `3` | `3` | `1.10%` | **2 TP** (`hiredis.c:177` + `829` `FIXME` leak), **1 FP** (file-scope global `ssl.c:152`) |
| `picohttpparser` (`master`) | `2` | `15` | `0` | `0` | `0.00%` | 0 FP |
| `nghttp2` (`1.64.0`) | `26` | `680` | `1` | `1` | `0.15%` | **1 FP** (`nghttp2_queue_push:62`, `if/else` branch escape) |
| `c-ares` (`1.34.4`) | `91` | `1,020` | `0` | `0` | `0.00%` | 0 FP |
| `zlib` (`1.3.1`) | `15` | `165` | `0` | `0` | `0.00%` | 0 FP |
| `curl` (`8.11.1`) | `170` | `3,090` | `56` | `48` | `1.55%` | Dominated by `out:` labeled-cleanup fallthrough, `Curl_safefree` naming, chained `field = var = alloc()`, container ownership transfer |
| **Total** | **`329`** | **`5,545`** | **`60`** | **`52`** | **`0.94%`** | Standalone FP high on `curl`; **0 new FPs in diff-regression mode** (`hiredis 1.0.0 -> 1.0.2` flags only `177`, `expat 2.4.8 -> 2.4.9` flags `0`) |

#### 4. Patch-Verification Gate (`streamguard/bench_real.py`, **author-constructed, n=8**)
Evaluated in `crs-streamguard:latest` (Clang `18.1.3`) across 3 targets (`libexpat`, `hiredis`, `picohttpparser`). **Note:** 5 of these 8 candidates are author-constructed defect variants modeling realistic chunk/leak failures (`expat_2.4.8` unpatched, `expat_2.4.9` upstream fix, and `hiredis_1.0.2` early-return leak are upstream code; the remaining variants are synthetic controls, not yet drawn from `crs-claude-code` / `crs-vincent` runs).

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

---

### Tightened Scope & 12-Week Plan

**Core targets (3):** `libexpat` (XML suspend/resume + buffer refill), `hiredis` (RESP framing + array/bulk allocation paths), `nghttp2` (HTTP/2 frame boundaries + `RST_STREAM`/`GOAWAY` state cleanup).
**Stretch targets (if ahead of schedule):** `picohttpparser`/`h2o`, `c-ares`, `curl`, `pgmoneta`-style wire/WAL boundary patterns.

- **Weeks 1-2 (Foundation & Baseline):** Run `crs-libfuzzer`, `crs-claude-code`, and `crs-vincent` via `oss-crs` on pinned CVEs across `libexpat`, `hiredis`, and `nghttp2` to build a real un-curated AI-patch + corpus dataset.
- **Weeks 3-4 (Lifecycle Harness & Seed Amplifier):** Build `tree-sitter-c` discovery of incremental feed/reset/suspend APIs and run `streamguard_chunk.h` as a `FETCH_DIR/seeds` replayer/amplifier downstream of `crs-libfuzzer` (auto-wrapping verified on `libexpat` and `hiredis` by Week 4).
- **Weeks 5-6 (AST Checker & Verifier Integration):** Fix the 3 measured AST FP classes (`labeled` cleanup fallthroughs, chained `field = var = alloc()`, file-scope statics) and integrate the 3-stage deterministic patch verifier with `libCRS apply-patch-build` and `apply-patch-test` by Week 6.
- **Weeks 7-8 (Multi-Schedule Differential & `nghttp2` Coverage):** Add `nghttp2` stateful frame-split + mid-stream abort LSan oracle (`CVE-2023-35945` class) and differential output equivalence to catch over-rejecting AI fixes.
- **Weeks 9-10 (Controlled Benchmark):** Evaluate `crs-streamguard` vs unmodified `crs-libfuzzer` (plus `FETCH_DIR` seed amplification) and unmodified `crs-claude-code` / `crs-vincent` patches on held-out CVEs under equal CPU, time, and LLM budgets; report AST precision/recall on audited patches.
- **Weeks 11-12 (Polish & Upstream Integration):** Finalize `oss-crs` registry manifests, multi-CRS compose examples (`bug-fixing-ensemble`), documentation, and upstream PR/report.

*(AI disclosure: Antigravity helped organize the prototype, Docker/WSL2 test scripts, and write-up; I reviewed all code and verified all `oss-crs` CLI runs, container builds, AST scans, and benchmarks in my session.)*
