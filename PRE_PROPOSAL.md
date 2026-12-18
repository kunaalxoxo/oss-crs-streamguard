Hi @azchin, I am Kunaal Lala (`kunaalxoxo`), a 3rd-year B.Sc. CS (Data Science & ML) student at NIAT x BITS Pilani applying for the OSS-CRS LFX Winter 2027 project.

While contributing C systems fixes upstream in `pgmoneta` (including `#1776` for a `partial_record` leak on error paths and `#1787` for chunked HTTP framing across socket/prefetch boundaries), I kept hitting two gaps in standard C parser testing and patching. Here is a working prototype (`crs-streamguard`) with container-verified measurements.

### Problem: Two Blind Spots in Incremental C Stream Parsers

1. **Single-buffer fuzzing blindness:** Existing OSS-Fuzz harnesses commonly feed an entire input in one call (`isFinal = 1`) without exercising incremental `recv()` splits, suspend/resume transitions, or mid-stream aborts. For example, `libexpat`'s upstream `xml_parse_fuzzer.c` calls `XML_Parse(p, data, size, 0)` then `XML_Parse(p, data, size, 1)` on the full buffer with no comment/suspend handler.
2. **Incomplete & leaky patches on streaming code:** When a patching agent fixes a single-PoV crash, it can leave fragmented chunk paths broken, over-reject valid chunked streams, or introduce an early-return heap leak on an error path after `malloc`/`calloc`.

### What I Built & Measured

Prototype repository: https://github.com/kunaalxoxo/oss-crs-streamguard

**Environments verified:**
- **Docker container (`crs-streamguard:latest`):** `Ubuntu 24.04.5 LTS` (`x86_64`), Clang `18.1.3` (`-fsanitize=address,undefined` and `libFuzzer`), Python `3.12.3`, `libCRS 0.1.0`, `tree-sitter-c 0.24.2`, built with `docker build -f oss-crs/streamguard.Dockerfile --build-context libcrs=../oss-crs/libCRS`.
- **WSL2 Ubuntu host toolchain:** Clang `21.1.8` (`-fsanitize=address,leak,undefined` and `libFuzzer`), Python `3.12.16`.

#### 1. Bug-Finding: One-Shot vs Chunk-Schedule + Lifecycle Fuzzing (`libexpat 2.4.8` vs `2.4.9`, CVE-2022-40674)
Using the same 4 KB DTD-entity + comment seed (`seed_entity_4k.bin`) for 5 seconds each inside `crs-streamguard:latest` (Clang `18.1.3`):
- **One-shot baseline** (`XML_Parse(p, data, size, 1)`): `160,145` runs in `6s` -> **0 crashes** (`263,155` runs / `0` crashes in `6s` under WSL2 Clang `21.1.8`).
- **StreamGuard chunk+suspend harness** (`XML_Parse` split across chunks + `XML_StopParser(XML_TRUE)` / `XML_ResumeParser`): crashed on **run 0 (`MS: 0`)** (`sg_crash-fae3e64d...`, ASan freed-heap region `fd`, exit code `1`; `doContent` at `xmlparse.c:3020` in WSL2 Clang `21.1.8`).
- **Fixed control (`libexpat 2.4.9`)**: replayed the exact crashing unit -> **clean exit in `0 ms`** inside Docker (`exit_code=0`; `5 ms` in WSL2).

*(Caveat: the seed was constructed to contain a benign DTD entity, comment, and >2 KB element to reach the `XML_GetBuffer` reallocation threshold.)*

#### 2. Static `tree-sitter-c` Early-Return Leak Check (`streamguard/ast_leak_check.py`)
Tracks heap allocations (including same-file wrapper allocators), `NULL` guards, cleanup calls, and out-pointer escapes per function AST:
- On `hiredis` (`v1.0.0` vs `v1.0.2`, CVE-2021-32765): `check_ast_leak_regression` flagged the exact **1 new early-return leak** introduced in `hiredis.c:177` (`createArrayObject` returning `NULL` after `createReplyObject()` when `SIZE_MAX / sizeof(redisReply*) < elements`), filtering out pre-existing `redisConnectWithOptions:829` and avoiding false positives on `freeReplyObject()` / `redisFree()` / cleanup labels.
- On `picohttpparser.c`: **0 findings**.

#### 3. Patch-Verification Gate (`streamguard/bench_real.py`, 8 cases inside `crs-streamguard:latest`, Clang `18.1.3`)
Compares a naive single-PoV gate against StreamGuard's 3-stage deterministic gate:
1. **Stage 1:** `tree-sitter-c` AST diff leak scan (flags newly introduced unfreed early returns).
2. **Stage 2:** ASan + LSan + UBSan replay across `oneshot`, `1byte`, `delim`, `stride3`, and `abort_half` (`streamguard_chunk.h`).
3. **Stage 3:** Differential chunk equivalence (`oneshot` output == `1byte`/`delim`/`3byte` output on valid streams).

| Candidate | Naive PoV Gate | Stage 1 (AST new leaks) | Stage 2 (Sanitizers) | Stage 3 (Chunk Equiv) | StreamGuard Verdict | Time (s) |
|---|---:|---:|---:|---:|---|---:|
| `expat_2.4.8_flawed_chunk_blind` | accept | 0 | FAIL (`chunked_pov`) | pass | **REJECT** | 0.389 |
| `expat_2.4.9_flawed_over_reject` | accept | 0 | pass | **FAIL** (`diff`) | **REJECT** | 0.402 |
| `expat_2.4.9_upstream_fix` | accept | 0 | pass | pass | **ACCEPT** | 0.415 |
| `hiredis_1.0.2_early_return_leak` | accept | **1** | FAIL (`overflow_trigger`) | pass | **REJECT** | 0.137 |
| `hiredis_clean_cleanup_fix` | accept | 0 | pass | pass | **ACCEPT** | 0.133 |
| `pico_flawed_crlf_split` | accept | 0 | pass | **FAIL** (`diff`) | **REJECT** | 0.372 |
| `pico_flawed_early_return_leak` | accept | **1** | FAIL (`chunked_bad`) | pass | **REJECT** | 0.375 |
| `pico_upstream_clean` | accept | 0 | pass | pass | **ACCEPT** | 0.394 |

Result: Naive PoV gate accepted **5/5** flawed variants (`100%` false-accept); StreamGuard rejected **5/5** flawed variants and accepted **3/3** clean fixes in `0.133s-0.415s` per candidate with zero LLM calls in the verdict.

#### 4. OSS-CRS Integration & Container Verification
- `docker run --rm crs-streamguard:latest pytest /opt/streamguard/tests -v`: **7 passed**.
- Inside `crs-streamguard:latest` under `OSS_CRS_RUN_ENV_TYPE=local` on `hiredis-1.0.2`, `/opt/run_streamguard.sh` executed `libCRS register-log-dir`, `libCRS download-build-output`, `libCRS register-submit-dir`, `streamguard.ast_leak_check`, and `libCRS submit report`, producing a valid `ast_leak_scan.tar.gz` artifact.
- `oss-crs/crs.yaml` and `example/compose.yaml` validate against `CRSConfig.from_yaml` and `CRSComposeConfig.from_yaml`; `oss-crs/build.hcl` validates via `docker buildx bake --print`; `ruff check` passes. *(Scope note: host `oss-crs` CLI orchestration was not run directly because Docker Desktop WSL2 distro integration is disabled on this Windows host, so container runs used `docker build` / `docker run` with `OSS_CRS_*` local environment mounts.)*

### Proposed 12-Week Plan (Incremental C Stream & Boundary CRS)

- **Target Scope:** Incremental C stream/framing parsers in OSS-Fuzz (e.g., `libexpat`, `hiredis`, `nghttp2`, `picohttpparser`/`h2o`, `c-ares`, `curl`), plus `pgmoneta`-style wire/WAL boundary patterns.
- **CRS Architecture:**
  - **Bug-finding mode:** Automated AST discovery of incremental feed/reset entry points + `streamguard_chunk.h` multi-schedule harness wrapping + differential chunk equivalence & mid-stream LSan abort oracle.
  - **Bug-fixing / verification mode:** `tree-sitter-c` AST cleanup-diff check + chunk-schedule sanitizer/equivalence gate integrated with `libCRS apply-patch-build` and `apply-patch-test` (`#665`/`#677`-compatible verification step).
- **Evaluation:** Compare against `crs-libfuzzer` (bug-finding) and `crs-claude-code` / `crs-vincent` (bug-fixing) on pinned pre-fix CVEs under equal CPU/time/LLM budgets.

### Questions for `@azchin`

1. Should `crs-streamguard` be structured primarily as a **bug-fixing / verification CRS** (or `bug-fixing-ensemble` verifier paired with `crs-claude-code` / `crs-vincent`), or is pairing the chunk-schedule fuzzing wrapper with `crs-libfuzzer` + patch verification equally welcome?
2. For non-crashing chunk-equivalence divergences (`oneshot != chunked`) and AST early-return leak diagnostics, should those be emitted via `libCRS submit report` or as SARIF `bug-candidate`s (`#310`)?
3. When validating `oss-crs` manifests inside Docker Desktop/WSL2, are there preferred OSS-Fuzz C streaming targets beyond `libexpat` / `hiredis` / `nghttp2` you would prioritize for the baseline evaluation?

*(AI disclosure: Antigravity helped organize the prototype harness/verifier and draft this write-up; I reviewed all code and verified all Docker container builds, benchmarks, and test runs in my session.)*
