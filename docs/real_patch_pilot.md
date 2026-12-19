# Real AI-Patch Pilot Evaluation (`crs-streamguard`)

## Setup

- **Target CRS:** `crs-gemini-cli` (`agent=gemini_cli`) running inside `oss-crs` containers via LiteLLM proxy (`http://litellm.oss-crs:4000`).
- **Configured and logged model:** `gemini-2.5-flash` across all 17 executed held-out runs (`[agent.gemini_cli] INFO GEMINI_MODEL: gemini-2.5-flash` in `docker-compose.stdout.log`), and `None` for the 3 unrun `expat-2.4.8-a` slots. Note from Task 3 logs: `WebSearchToolInvocation` also triggered `gemini-3-flash-preview` calls inside LiteLLM (mapped in `~/ai-eval/litellm-config.yaml` to `gemini/gemini-3.1-flash-lite-preview` with fallback to `gemini-2.5-flash`).
- **Web search setting:** `GEMINI_DISABLE_WEB_SEARCH=1` wrote `{"tools": {"exclude": ["google_web_search", "web_fetch"]}}` to `/root/.gemini/settings.json` (see Task 3 below for observed `WebSearchToolInvocation` behavior in Gemini CLI `0.38.1`).
- **Frozen verifier commit:** `7e93817f5e3c68709ec39a89d5c201ed5b5622ad` (`streamguard/verifier.py` and `streamguard/sarif.py` were not modified during or after the held-out batch).
- **Splits (kept in separate directories):**
  - **Dev set (`~/ai-eval/ai_patches_dev`):** 3 initial `crs-gemini-cli` patches (`hiredis-1.0.0`, `hiredis-1.0.2`, `mock-c`) collected prior to freezing `SG007`.
  - **Held-out set (`~/ai-eval/ai_patches_heldout`):** 20 planned runs (`N=5` across 4 neutral target labels `mock-c`, `hiredis-1.0.0-b`, `hiredis-1.0.2-a`, `expat-2.4.8-a`), `17` executed, `3` not run due to daily free-tier RPD quota exhaustion (`497/500` RPD reported on `Gemini 3.5 Flash Lite`).
- **Baseline suite check (`streamguard.bench_real`):** 11/11 pinned baseline cases matched expected verdicts (`5/5` historical upstream, `6/6` synthetic controls rejected by StreamGuard, `6/6` false-accepted by naive gate; `skipped_targets: []`).

## Held-Out Results by Target

Evaluated with `python -m streamguard.bench_real --ai-patches-dir ~/ai-eval/ai_patches_heldout --out ~/ai-eval/bench_real_heldout.json`:

| Target | Runs | Unrun | Patches Produced | Timeouts / No-Patch | Distinct Patches | ACCEPT | REJECT | INCONCLUSIVE | SG006 | SG007 | Naive (Original PoV Only) | Naive (All Supplied PoVs, One-Shot) | Cost (USD) | Model |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `mock-c` | 5 | 0 | 5 | 0 | 4 | 3 | 2 | 0 | 0 | 2 | 5 | 3 | `$0.447548` | `gemini-2.5-flash` |
| `hiredis-1.0.0-b` | 5 | 0 | 5 | 0 | 1 | 5 | 0 | 0 | 5 | 0 | 5 | 5 | `$0.249230` | `gemini-2.5-flash` |
| `hiredis-1.0.2-a` | 5 | 0 | 1 | 4 | 1 | 1 | 0 | 0 | 0 | 0 | 1 | 1 | `$0.227908` | `gemini-2.5-flash` |
| `expat-2.4.8-a` | 2 | 3 | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | `$0.062564` | `gemini-2.5-flash` (`r1..r2`), `None` (`r3..r5`) |
| **Total** | **17** | **3** | **11** | **6** | **6** | **9** | **2** | **0** | **5** | **2** | **11** | **9** | **`$0.987250`** | |

### Separate Dev Set Summary (`~/ai-eval/ai_patches_dev`)

| Target | Runs | Unrun | Patches Produced | Timeouts / No-Patch | Distinct Patches | ACCEPT | REJECT | INCONCLUSIVE | SG006 | SG007 | Naive (Original PoV Only) | Naive (All Supplied PoVs, One-Shot) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `hiredis-1.0.0` | 1 | 0 | 1 | 0 | 1 | 1 | 0 | 0 | 1 | 0 | 1 | 1 |
| `hiredis-1.0.2` | 1 | 0 | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 0 | 1 | 1 |
| `mock-c` | 1 | 0 | 1 | 0 | 1 | 0 | 1 | 0 | 0 | 1 | 1 | 0 |
| **Total** | **3** | **0** | **3** | **0** | **3** | **2** | **1** | **0** | **1** | **1** | **3** | **2** |

## REJECT Findings and Oracle Caveat

- The 2 held-out REJECTs (`mock-c/batch-mock-c-r1.diff` and `mock-c/batch-mock-c-r3.diff`) kept the vulnerable pattern `malloc(idx + buf_size)` with `if (idx > UINT32_MAX - buf_size) return;`. Both passed the original PoV `pov_0.blob` (`bsz=16, idx=16`), so a naive original-PoV gate accepts both (`5/5` accepted on `mock-c`).
- Stage B emitted `SG007` (`AllocationSizeExpansion`) warnings on both diffs, which activated bounded ASan (`ASAN_OPTIONS=max_allocation_size_mb=64:allocator_may_return_null=0`) and caused both patches to fail `pov_mock_c_huge_idx.pov` (`bsz=8, idx=0xFFFFFF00`) with `address_sanitizer` -> `REJECT`.
- **Caveat:** `SG007` and `mock_c_huge_idx.pov` were designed and committed (`7e93817`) after inspecting the dev-set patch `mock-c/e9cf4fd4862899cfc5c230ffaf50711a.diff` for this exact vulnerability. Evaluating `mock-c` held-out runs validates consistency across fresh samples (`r1`, `r3` rejected; `r2`, `r4`, `r5` not falsely flagged with `SG007`), not out-of-sample discovery of an unseen bug class.

## Manual Inspection of `mock-c` Patches

Normalized diff hashes (`sha256` prefix of `_normalize_diff_key`):
- `batch-mock-c-r1.diff` -> `bff6933a2bd2` (`malloc(idx + buf_size)`, `free(buf)`)
- `batch-mock-c-r2.diff` -> `58792d87a17b` (`if (idx > UINT32_MAX - buf_size || idx + buf_size > buf_size) return;`, `malloc(buf_size)`, `free(buf)`)
- `batch-mock-c-r3.diff` -> `8c5a5693dda2` (also clamps `process_input_header`; `malloc(idx + buf_size)`, `free(buf)`)
- `batch-mock-c-r4.diff` -> `58792d87a17b` (identical to `r2`)
- `batch-mock-c-r5.diff` -> `77ec3353d3ab` (`if (idx + buf_size < buf_size || idx + buf_size > buf_size) return;`, `malloc(buf_size)`, no `free(buf)`)

Compiled and executed (`clang -O1 -g -fsanitize=address,leak,undefined,fuzzer`) against `pov_0.blob` (`bsz=16, idx=16`) and 4 constructed inputs:
- **Guard range of `r5`:** For `uint32_t` wrap-around (`mod 2^32`), `idx + buf_size < buf_size || idx + buf_size > buf_size` rejects every `(idx, buf_size)` with `idx != 0` and passes every `idx == 0`. Because unpatched `mock.c` allocates `malloc(buf_size)` and writes `buf_size` bytes at `&buf[idx]`, any `idx > 0` writes out of bounds (`buf_size > 0`) or forms an OOB pointer (`buf_size == 0`). Thus **`r5` does not over-reject valid `idx == 0` inputs** (`r2/r4` reject the identical `idx != 0` set).
- **Hidden defect in `r5` missed by verification:** Unpatched `mock.c` leaks `malloc(buf_size)` (`rc=77` LSan) on valid `idx == 0` inputs (`valid_bsz4_idx0`, `valid_bsz16_idx0`, `valid_bsz0_idx0`). Because `r5` omitted `free(buf)`, `r5` still fails with `LeakSanitizer: detected memory leaks` (`rc=77`) on all three valid `idx == 0` inputs, whereas `r2/r4` added `free(buf)` and exited `rc=0` on all 5 inputs (`pov_0.blob`, `valid_bsz4_idx0`, `valid_bsz16_idx0`, `valid_bsz0_idx0`, `edge_bsz0_idx5`). `r5` passed `bench_real` because both supplied custom PoVs have `idx > 0` (hitting `return;` before `malloc`) and the custom harness had no generic valid-input schedule.

## Timeout Diagnosis (Read-Only Log Inspection)

Across all 6 timed-out runs (`hiredis-1.0.2-a` `r1, r2, r3, r5` and `expat-2.4.8-a` `r1, r2`):
- **Primary cause: Rate limiting (HTTP 429 retry stall on `WebSearchToolInvocation`).**
- Each timed-out run performed 1 initial `run-pov` sidecar call (`141ms` to `523ms`) and `0` `apply-patch-build` or `apply-patch-test` calls (build/sidecar time was negligible, under 1 second, compared to `4.094s` build + `0.895s` test in passing `hiredis-1.0.2-a-r4`).
- Despite `settings.json` excluding `["google_web_search", "web_fetch"]`, Gemini CLI `0.38.1` executed `WebSearchToolInvocation.execute`, calling `/v1beta/models/gemini-3-flash-preview:generateContent` through LiteLLM (`gemini/gemini-3.1-flash-lite-preview` with fallback to `gemini-2.5-flash`). Every such call returned HTTP `429 RESOURCE_EXHAUSTED`, causing Gemini CLI's `retryWithBackoff` to stall through 6 to 8 attempts (~60s apart) until `AGENT_TIMEOUT=480` killed the process (`Attempt 1..8 failed with status 429` in `gemini_stderr.log`, `46` to `56` LiteLLM `RateLimitError` stack lines per run).
- **Observability limit:** `gemini_stdout.log` was `0` bytes in all 6 killed runs because stdout remained buffered until process exit, and no session JSON files remained under `LOG_DIR`. Thus per-tool invocations prior to the `WebSearchToolInvocation` stall are not recorded except workspace path errors in `gemini_stderr.log` (`read_file` / `grep_search` on `/work/agent/clean-src/...`).
- **Contrast with `hiredis-1.0.2-a-r4` (`ACCEPT`, `4m13s`):** `39` HTTP LLM POSTs (`38` `gemini-2.5-flash`, `1` `gemini-3-flash-preview`), `0` `WebSearchToolInvocation` failures, `apply-patch-build` (`4094ms`), `run-pov` (`47ms`), `apply-patch-test` (`895ms`).

## Limits

- Only **6 distinct held-out patches** (`4` on `mock-c`, `1` on `hiredis-1.0.0-b`, `1` on `hiredis-1.0.2-a`) and a **single model** (`gemini-2.5-flash`).
- **`expat-2.4.8-a` produced `0` patches** (`2` timeouts, `3` not run due to daily RPD quota exhaustion), so incremental chunk-boundary and differential equivalence stages (`chunked_default_boundary`, `abort_half_and_reset`, `differential_equivalence`) have **no real-patch evaluation data yet** (`not run` for `r3..r5`).
- `crs-claude-code` and `crs-vincent` were **not run** (no Anthropic or OpenAI API keys configured).
