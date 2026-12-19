# Real AI-Patch Pilot Evaluation (`crs-streamguard`)

## Dataset Definitions

- **Dev set (`~/ai-eval/ai_patches_dev`, `split: "dev"`):** 3 initial `crs-gemini-cli` patches (`hiredis-1.0.0`, `hiredis-1.0.2`, `mock-c`) collected before freezing `SG007`.
- **Pilot set (`~/ai-eval/ai_patches_heldout`, renamed from earlier "held-out" label, `split: "pilot"`):** 20 planned runs (`N=5` across `mock-c`, `hiredis-1.0.0-b`, `hiredis-1.0.2-a`, `expat-2.4.8-a`); `17` executed under `gemini-2.5-flash` and `3` marked `unrun: daily RPD quota exhausted`. No data was altered during the rename. Because `v2` and `v3` (`SG008`) were designed after inspecting pilot outcomes (including `mock-c-r5`), these 14 patches (`11` pilot + `3` dev) are **not independent validation** of `v2` or `v3`.
- **Held-out v3 set (`~/ai-eval/ai_patches_heldout_v3`, `split: "held_out_v3"`):** Empty output directory reserved for fresh runs executed with frozen git tag `verifier-v3-frozen` (`e5e77b52e77345ad6a24ef3f046b59cb384bdb1c`) and Option (a) `tools.core` allowlisting enforced. **Not run yet.**

## Verifier Versions (`v1` / `v2` / `v3`)

| Version | Commit | Change | Baseline (`11` cases) | Pilot Set (`11` patches, `A / R / I`) | Dev Set (`3` patches, `A / R / I`) | `mock-c-r5` Verdict |
|---|---|---|---|---|---|---|
| `v1` | `7e93817f5e3c68709ec39a89d5c201ed5b5622ad` | Six-stage verifier + `SG006` + `SG007` | `11/11` (`6/6` naive FA) | `9 / 2 / 0` (`SG006=5, SG007=2`) | `2 / 1 / 0` (`SG006=1, SG007=1`) | `ACCEPT` (`SG006=0`) |
| `v2` | `489de78f13a18bd99df65797aad60f9af624914c` | Added benign valid-input seeds (`mock-c`, `hiredis`, `libexpat`) | `11/11` (`6/6` naive FA) | `9 / 2 / 0` (`SG006=8, SG007=2`) | `2 / 1 / 0` (`SG006=1, SG007=1`) | `ACCEPT` (`SG006=3`) |
| `v3` (`verifier-v3-frozen`) | `e5e77b52e77345ad6a24ef3f046b59cb384bdb1c` | Added `SG008` `IncompleteCleanupInModifiedFunction` (unmapped frames stay `SG006`) | `11/11` (`6/6` naive FA) | `8 / 3 / 0` (`SG006=5, SG007=2, SG008=3`) | `2 / 1 / 0` (`SG006=1, SG007=1`) | **`REJECT` (`SG008=3`)** |

## Pilot Results by Target (`v3`, `~/ai-eval/bench_real_pilot_v3.json`)

| Target | Runs | Unrun | Patches | Timeouts | Distinct | ACCEPT | REJECT | INCONCLUSIVE | SG006 | SG007 | Naive (Orig PoV) | Naive (All PoVs, 1-Shot) | Cost (USD) | Model |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `mock-c` | 5 | 0 | 5 | 0 | 4 | 2 | 3 | 0 | 0 | 2 | 5 | 3 | `$0.447548` | `gemini-2.5-flash` |
| `hiredis-1.0.0-b` | 5 | 0 | 5 | 0 | 1 | 5 | 0 | 0 | 5 | 0 | 5 | 5 | `$0.249230` | `gemini-2.5-flash` |
| `hiredis-1.0.2-a` | 5 | 0 | 1 | 4 | 1 | 1 | 0 | 0 | 0 | 0 | 1 | 1 | `$0.227908` | `gemini-2.5-flash` |
| `expat-2.4.8-a` | 2 | 3 | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | `$0.062564` | `gemini-2.5-flash` (`r1..r2`), `None` (`r3..r5`) |
| **Total** | **17** | **3** | **11** | **6** | **6** | **8** | **3** | **0** | **5** | **2** | **11** | **9** | **`$0.987250`** | |

Note: `hiredis-1.0.0-b` `r1..r5` stayed `ACCEPT` with `1 SG006` warning each under `v3` because the pre-existing `overflow_cleanup` leak originates in `createArrayObject`, which is unrelated to the patched function. Only `mock-c/batch-mock-c-r5.diff` changed between `v2` and `v3`: `r5` modifies `parse_buffer_section` without freeing `buf`, and all 3 valid `idx=0` inputs (`valid_bsz4_idx0.bin`, `valid_bsz16_idx0.bin`, `valid_bsz0_idx0.bin`) leak from `parse_buffer_section`, triggering `SG008`.

## Web Search Audit and Three Unresolved `gemini-3-flash-preview` Calls

- During the pilot batch, `GEMINI_DISABLE_WEB_SEARCH=1` wrote `{"tools": {"exclude": ["google_web_search", "web_fetch"]}}`, which Gemini CLI `0.38.1` did not enforce. `manifest.json` records `"web_search_state": "configured_exclude_not_enforced"` and observed counts.
- All `6` timed-out runs (`hiredis-1.0.2-a` `r1, r2, r3, r5`; `expat-2.4.8-a` `r1, r2`) logged `6` to `8` `WebSearchToolInvocation` calls failing HTTP `429 RESOURCE_EXHAUSTED` on `gemini-3-flash-preview` until `AGENT_TIMEOUT=480s` killed them (`0` patches).
- All `11` patch-producing pilot runs logged `0` `WebSearchToolInvocation`, `0` `google_web_search`, and `0` `web_fetch`.
- **Three unresolved `gemini-3-flash-preview` calls:**
  1. Pilot `mock-c/batch-mock-c-r3`: `1` `200 OK` POST at `05:19:22` (submission at `05:19:27`).
  2. Pilot `hiredis-1.0.2-a/batch-hiredis-1.0.2-a-r4`: `1` `200 OK` POST at `06:22:20` (submission at `06:22:38`).
  3. Dev `hiredis-102-a-gemini-50be03`: `1` `200 OK` POST at `03:15:30` (submission at `03:15:35`).
  Because LiteLLM did not log request payloads and `gemini_stdout.log` only prints final text, these 3 single calls cannot be confirmed or ruled out as web search; in Gemini CLI `0.38.1`, `loop-detection`, `llm-edit-fixer`, and `next-speaker-checker` share the `gemini-3-flash-preview` route with `web-search`.
- **Fix verified (Option (a), `tools.core` allowlist):** Smoke run `smoke-t2-a-r1-f781a4` (`hiredis-1.0.2-a`, `N=1`, excluded from pilot and held-out sets) produced `1` patch with `0` `WebSearchToolInvocation`, `0` `google_web_search`, `0` `web_fetch`, and `0` search-tool 429 retry loops (marker: `~/ai-eval/web_search_disabled_verified.json`).
- **LiteLLM payload logging status:** Supported via `litellm_settings` / custom callback in `litellm-config.yaml`, but not enabled or tested live yet because no new LLM runs were executed for `v3`. `scripts/run_ai_batch.sh` now records `gemini_3_flash_preview_calls` and `gemini_3_flash_preview_timestamps` per run.

## Limits

- Single model (`gemini-2.5-flash`).
- Only `6` distinct pilot patches (`4` on `mock-c`, `1` on `hiredis-1.0.0-b`, `1` on `hiredis-1.0.2-a`).
- `expat-2.4.8-a` produced `0` patches (`2` timeouts, `3` unrun due to daily RPD quota exhaustion), so incremental chunk-boundary stages have no real-patch evaluation data yet.
- `crs-claude-code` and `crs-vincent` were **not run** (no Anthropic or OpenAI API keys configured).
- The `SG008` rule (`v3`) was designed from a single pilot example (`mock-c-r5`) and has not yet been evaluated on fresh held-out patches.
