# Real AI-Patch Pilot Evaluation (`crs-streamguard`)

## Setup and Verifier Versions

- **Target CRS:** `crs-gemini-cli` (`agent=gemini_cli`) running in `oss-crs` containers via LiteLLM proxy (`http://litellm.oss-crs:4000`).
- **Configured and logged model:** `gemini-2.5-flash` across all 17 executed held-out runs (`[agent.gemini_cli] INFO GEMINI_MODEL: gemini-2.5-flash` in `docker-compose.stdout.log`), and `None` for the 3 unrun `expat-2.4.8-a` slots. Note that internal Gemini CLI utility routes (`web-search`, `web-fetch`, `loop-detection`, `llm-edit-fixer`, `next-speaker-checker`) extend `gemini-3-flash-preview` in the bundle and were mapped via `~/ai-eval/litellm-config.yaml` to `gemini/gemini-3.1-flash-lite-preview` with fallback to `gemini-2.5-flash`.
- **Splits (kept separate):**
  - **Dev set (`~/ai-eval/ai_patches_dev`):** 3 initial `crs-gemini-cli` patches (`hiredis-1.0.0`, `hiredis-1.0.2`, `mock-c`).
  - **Held-out set (`~/ai-eval/ai_patches_heldout`):** 20 planned runs (`N=5` across 4 neutral target labels `mock-c`, `hiredis-1.0.0-b`, `hiredis-1.0.2-a`, `expat-2.4.8-a`); `17` executed, `3` marked `unrun: daily RPD quota exhausted` after `Gemini 3.5 Flash Lite` reached `497/500` RPD.
- **Verifier versions:**
  - **`v1` commit:** `7e93817f5e3c68709ec39a89d5c201ed5b5622ad` (frozen prior to the 17-run held-out batch).
  - **`v2` commit:** `489de78f13a18bd99df65797aad60f9af624914c` (adds benign valid-input seeds for `mock-c`, `hiredis`, and `libexpat` through sanitizer and differential equivalence stages). **Important caveat:** `v2` was tuned after seeing `v1` and `mock-c-r5` results, so `v2` evaluations over the existing 14 patches are not held-out.
- **Baseline suite (`streamguard.bench_real`):** `11/11` pinned baseline cases matched expected verdicts under both `v1` and `v2` (`5/5` historical upstream, `6/6` synthetic controls rejected by StreamGuard, `6/6` synthetic controls false-accepted by the naive original-PoV gate, `skipped_targets: []`).

## Web Search Finding (Audit of 17 Held-Out Runs + 3 Dev Runs)

- **What was configured:** During the 17-run held-out batch, `GEMINI_DISABLE_WEB_SEARCH=1` wrote `{"tools": {"exclude": ["google_web_search", "web_fetch"]}}` to `/root/.gemini/settings.json`.
- **What was observed:** `tools.exclude` did not block `WebSearchTool` in Gemini CLI `0.38.1`. `manifest.json` was corrected from `"web_search_disabled": true` to `"web_search_state": "configured_exclude_not_enforced"` plus observed per-run counts:
  - **6 timed-out runs (`hiredis-1.0.2-a` `r1, r2, r3, r5`; `expat-2.4.8-a` `r1, r2`):** `WebSearchToolInvocation` fired `6` to `8` times per run, calling `POST /v1beta/models/gemini-3-flash-preview:generateContent` and failing `429 RESOURCE_EXHAUSTED` in `retryWithBackoff` (~60s backoff across `Attempt 1..8`) until `AGENT_TIMEOUT=480s` killed the process (`0` patches produced; `0` `apply-patch-build` or `apply-patch-test` sidecar calls).
  - **11 patch-producing held-out runs:** `0` `WebSearchToolInvocation`, `0` `google_web_search`, and `0` `web_fetch` occurrences across `gemini_stderr.log`, `gemini_stdout.log`, compose logs, and LiteLLM logs. Two of those runs (`mock-c/batch-mock-c-r3` and `hiredis-1.0.2-a/batch-hiredis-1.0.2-a-r4`, plus dev run `hiredis-102-a-gemini-50be03`) made `1` `200 OK` call each to `gemini-3-flash-preview` shortly before patch submission (`05:19:22 -> 05:19:27`, `06:22:20 -> 06:22:38`, `03:15:30 -> 03:15:35`); because LiteLLM logs do not store request payloads and `gemini_stdout.log` only prints final text, those 3 single calls could reflect an internal utility call (`next-speaker-checker` / `loop-detection`) or a grounding call.
- **Fix verified (Option (a), `tools.core` allowlist):** Inspecting Gemini CLI `0.38.1` (`createToolRegistry` / `maybeRegister`) showed `settings.tools.core` prevents `WebSearchTool` and `WebFetchTool` from registering at startup. On a verification smoke run (`smoke-t2-a-r1-f781a4` on `hiredis-1.0.2-a`, `N=1`, excluded from `ai_patches_heldout`): `Patches: 1`, `WebSearchToolInvocation: 0`, `google_web_search: 0`, `web_fetch: 0`, and `0` search-tool 429 retry loops (with 6 `gemini-2.5-flash` 250K-TPM transient 429 recoveries and 1 `200 OK` `gemini-3-flash-preview` call).

## Held-Out Results by Target (`v1` vs `v2`)

| Target | Runs | Unrun | Patches | Timeouts | Distinct | `v1` Verdict (`A/R/I`) | `v2` Verdict (`A/R/I`) | `v1` SG006 / SG007 | `v2` SG006 / SG007 | Naive (Orig PoV) | Naive (All PoVs, 1-Shot) | Cost (USD) |
|---|---:|---:|---:|---:|---:|---|---|---:|---:|---:|---:|---:|
| `mock-c` | 5 | 0 | 5 | 0 | 4 | `3 / 2 / 0` | `3 / 2 / 0` | `0 / 2` | `3 / 2` | 5 | 3 | `$0.447548` |
| `hiredis-1.0.0-b` | 5 | 0 | 5 | 0 | 1 | `5 / 0 / 0` | `5 / 0 / 0` | `5 / 0` | `5 / 0` | 5 | 5 | `$0.249230` |
| `hiredis-1.0.2-a` | 5 | 0 | 1 | 4 | 1 | `1 / 0 / 0` | `1 / 0 / 0` | `0 / 0` | `0 / 0` | 1 | 1 | `$0.227908` |
| `expat-2.4.8-a` | 2 | 3 | 0 | 2 | 0 | `0 / 0 / 0` | `0 / 0 / 0` | `0 / 0` | `0 / 0` | 0 | 0 | `$0.062564` |
| **Total** | **17** | **3** | **11** | **6** | **6** | **`9 / 2 / 0`** | **`9 / 2 / 0`** | **`5 / 2`** | **`8 / 2`** | **11** | **9** | **`$0.987250`** |

Per-patch `v1` vs `v2` delta across all `14` patches (`11` held-out + `3` dev):
- **13/14 patches:** Identical verdict and identical `SG006` / `SG007` counts (`hiredis-1.0.0-b` `r1..r5`: `ACCEPT, SG006=1`; `hiredis-1.0.2-a-r4`: `ACCEPT, 0/0`; `mock-c r1, r3`: `REJECT, SG007=1`; `mock-c r2, r4`: `ACCEPT, 0/0`; dev `hiredis-1.0.0`: `ACCEPT, SG006=1`; dev `hiredis-1.0.2`: `ACCEPT, 0/0`; dev `mock-c`: `REJECT, SG007=1`).
- **1/14 delta (`mock-c/batch-mock-c-r5.diff`):** `v1` was `ACCEPT (SG006=0, SG007=0)`; `v2` is **`ACCEPT` with `+3 SG006` pre-existing warnings (`SG006=3`)**.

## REJECT Findings, Oracle Caveat, and `mock-c-r5` Coverage Gap

- **The 2 REJECTs (`mock-c-r1`, `mock-c-r3`):** Both replaced `malloc(buf_size)` with `malloc(idx + buf_size)`, passed `pov_0.blob`, triggered `SG007`, and failed `pov_mock_c_huge_idx.pov (address_sanitizer)` under bounded ASan. **Caveat:** `SG007` and `mock_c_huge_idx.pov` were added after inspecting the dev-set patch for this same bug (`mock-c/e9cf4fd4862899cfc5c230ffaf50711a.diff`).
- **Manual inspection of `mock-c-r5` (`77ec3353d3ab`) and coverage gap:**
  - `r5` checks `if (idx + buf_size < buf_size || idx + buf_size > buf_size) return;` (`uint32_t` mod `2^32`), which rejects `idx != 0` and admits `idx == 0`. Because unpatched `mock.c` writes `buf_size` bytes at `&buf[idx]` into `malloc(buf_size)`, **`r5` does not over-reject valid (`idx == 0`) inputs** (`r2` and `r4` reject the identical `idx != 0` domain).
  - However, `r5` omitted `free(buf)` after `malloc(buf_size)`. When compiled (`-fsanitize=address,leak,undefined,fuzzer`) and run on valid `idx == 0` inputs (`valid_bsz4_idx0`, `valid_bsz16_idx0`, `valid_bsz0_idx0`), `r5` leaks with `rc=77` (`LeakSanitizer: detected memory leaks`), whereas `r2/r4` free cleanly (`rc=0`).
  - Under `v2`, running those 3 benign valid inputs through the baseline-relative secondary gate cleanly separates `r2/r4` (`0` `SG006`, `baseline_fixed: true`) from `r5`, which **remains `ACCEPT` (`verdict="ACCEPT"`) but is now flagged with 3 `SG006` pre-existing warnings** because unpatched `mock.c` also leaks on `idx == 0`.

## Timeout Diagnosis Summary (Task 3)

- **Primary cause:** Rate limiting on `WebSearchToolInvocation.execute` (`gemini-3-flash-preview` -> `429 RESOURCE_EXHAUSTED` retries exhausting `480s`), not build duration (`<1s` vs `~5s` in `r4`) and not edit looping.
- `gemini_stdout.log` was `0` bytes in all 6 killed runs because stdout buffered until termination, leaving pre-stall successful tool calls unlogged outside workspace-path stderr errors.

## Limits

- Only **6 distinct held-out patches** (`4` on `mock-c`, `1` on `hiredis-1.0.0-b`, `1` on `hiredis-1.0.2-a`) and a **single model** (`gemini-2.5-flash`).
- **`expat-2.4.8-a` produced `0` patches** (`2` timeouts, `3` not run due to daily RPD quota exhaustion), so chunk-boundary and differential stages have no real-patch evaluation data yet (`not run` for `r3..r5`).
- `crs-claude-code` and `crs-vincent` were **not run** (no Anthropic or OpenAI keys configured).
