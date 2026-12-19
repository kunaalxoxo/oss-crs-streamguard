#!/usr/bin/env bash
# Batch evaluation runner for crs-gemini-cli via oss-crs on neutral C targets.
# Disables Gemini CLI web search tools (google_web_search, web_fetch) via settings.json
# and records every attempt (patch produced, timeout, no-patch, error) in manifest.json.
set -euo pipefail

N="${N:-5}"
AGENT_TIMEOUT="${AGENT_TIMEOUT:-480}"
RUN_TIMEOUT="${RUN_TIMEOUT:-580}"
SLEEP_BETWEEN="${SLEEP_BETWEEN:-12}"
GEMINI_MODEL="${GEMINI_MODEL:-gemini-2.5-flash}"
SYNC_ONLY="${SYNC_ONLY:-0}"
UNRUN_NOTE="${UNRUN_NOTE:-}"

AI_ROOT="${AI_ROOT:-$HOME/ai-eval}"
ENV_FILE="${ENV_FILE:-$AI_ROOT/.env}"
OUT_DIR="${OUT_DIR:-$AI_ROOT/ai_patches_heldout}"
WORK_DIR="${WORK_DIR:-$AI_ROOT/work_batch}"
OSS_CRS="${OSS_CRS:-$HOME/sg-bench/venv/bin/oss-crs}"

if [ -f "$ENV_FILE" ]; then
  set -a
  # shellcheck disable=SC1090
  source "$ENV_FILE"
  set +a
fi

mkdir -p "$AI_ROOT" "$OUT_DIR" "$WORK_DIR"

# 1. Prepare a local crs-gemini-cli checkout with web search tools excluded when GEMINI_DISABLE_WEB_SEARCH=1
CRS_LOCAL="$AI_ROOT/crs-gemini-cli-noweb"
if [ ! -d "$CRS_LOCAL/.git" ]; then
  SEED_SRC="$AI_ROOT/smoke_mockc/work/crs_compose/crs_src/crs-gemini-cli"
  if [ -d "$SEED_SRC/.git" ]; then
    cp -a "$SEED_SRC" "$CRS_LOCAL"
  else
    git clone --depth 1 https://github.com/Team-Atlanta/crs-gemini-cli.git "$CRS_LOCAL"
  fi
fi

python3 - "$CRS_LOCAL/agents/gemini_cli.py" << 'PY'
import sys
from pathlib import Path

p = Path(sys.argv[1])
txt = p.read_text(encoding="utf-8")
if "GEMINI_DISABLE_WEB_SEARCH" not in txt:
    old = '    settings_path.write_text("{}\\n")'
    new = (
        '    import json as _json\n'
        '    if os.environ.get("GEMINI_DISABLE_WEB_SEARCH") == "1":\n'
        '        settings_data = {"tools": {"exclude": ["google_web_search", "web_fetch"]}}\n'
        '    else:\n'
        '        settings_data = {}\n'
        '    settings_path.write_text(_json.dumps(settings_data) + "\\n")'
    )
    assert old in txt, "Expected settings_path.write_text anchor in gemini_cli.py"
    p.write_text(txt.replace(old, new, 1), encoding="utf-8")
PY

COMPOSE="$AI_ROOT/compose-gemini-batch.yaml"
LITELLM_CFG="$AI_ROOT/litellm-config.yaml"
cat > "$COMPOSE" << EOF
run_env: local
docker_registry: local

oss_crs_infra:
  cpuset: "0-1"
  memory: "4G"

crs-gemini-cli:
  cpuset: "2-5"
  memory: "8G"
  llm_budget: 2
  source:
    local_path: "$CRS_LOCAL"
  additional_env:
    CRS_AGENT: gemini_cli
    GEMINI_MODEL: $GEMINI_MODEL
    AGENT_TIMEOUT: "$AGENT_TIMEOUT"
    GEMINI_DISABLE_WEB_SEARCH: "1"

llm_config:
  litellm:
    mode: internal
    internal:
      config_path: $LITELLM_CFG
EOF

if [ "$SYNC_ONLY" != "1" ]; then
  echo "=== Prepare crs-gemini-cli (web search disabled) ==="
  "$OSS_CRS" prepare --compose-file "$COMPOSE" --work-dir "$WORK_DIR"
fi

# 2. Target definitions: label | fuzz_proj_path | harness | pov_path | verifier_target_kind | verifier_base_src
MOCK_HARNESS="$OUT_DIR/mock-c/mock_c_harness.c"
MOCK_HUGE_POV="$OUT_DIR/mock-c/mock_c_huge_idx.pov"
mkdir -p "$OUT_DIR/mock-c"
cat > "$MOCK_HARNESS" << 'EOF'
#include "mock.c"
extern int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    parse_buffer_section(Data, Size);
    return 0;
}
EOF
python3 -c "import struct; open('$MOCK_HUGE_POV','wb').write(struct.pack('<II', 8, 0xFFFFFF00) + b'AAAAAAAA')"

MOCK_POV="$AI_ROOT/smoke_mockc/work/crs_compose/16e3b0004808/address/runs/smoke-1-40f4d4/EXCHANGE_DIR/mock-c-project_980746e249cc/fuzz_parse_buffer/povs/pov_0.blob"

TARGETS=(
  "mock-c|$AI_ROOT/smoke_mockc/mock-c-project|fuzz_parse_buffer|$MOCK_POV|custom|$AI_ROOT/smoke_mockc/mock-c-src"
  "hiredis-1.0.0-b|$AI_ROOT/targets/hiredis-1.0.0-b|fuzz_hiredis|$AI_ROOT/povs/pov_hiredis_b.bin|hiredis|$HOME/sg-bench/hiredis-1.0.0"
  "hiredis-1.0.2-a|$AI_ROOT/targets/hiredis-1.0.2-a|fuzz_hiredis_overflow|$AI_ROOT/povs/pov_hiredis_a.bin|hiredis|$HOME/sg-bench/hiredis-1.0.2"
  "expat-2.4.8-a|$AI_ROOT/targets/expat-2.4.8-a|fuzz_expat_sg|$AI_ROOT/povs/pov_expat_a.bin|libexpat|$HOME/sg-bench/expat-2.4.8"
)

MANIFEST_JSON="$OUT_DIR/manifest.json"
if [ ! -f "$MANIFEST_JSON" ]; then
  echo "[]" > "$MANIFEST_JSON"
fi

# Build each target once cleanly before N runs
if [ "$SYNC_ONLY" != "1" ]; then
  for spec in "${TARGETS[@]}"; do
    IFS='|' read -r label proj harness pov vkind vbsrc <<< "$spec"
    echo "=== Build target: $label ==="
    extra_build_args=()
    if [ "$label" = "mock-c" ]; then
      extra_build_args=(--target-source-path "$AI_ROOT/smoke_mockc/mock-c-src")
    fi
    "$OSS_CRS" build-target --compose-file "$COMPOSE" --work-dir "$WORK_DIR" --fuzz-proj-path "$proj" "${extra_build_args[@]}"
  done
fi

# 3. Execute N held-out runs per target (or sync completed runs from $WORK_DIR when SYNC_ONLY=1)
for spec in "${TARGETS[@]}"; do
  IFS='|' read -r label proj harness pov vkind vbsrc <<< "$spec"
  mkdir -p "$OUT_DIR/$label"
  for i in $(seq 1 "$N"); do
    run_id="batch-${label}-r${i}"
    safe_run_id="${run_id//./-}"
    run_rc=0
    unrun_reason=""

    if [ "$SYNC_ONLY" != "1" ]; then
      echo "=== Run $run_id (model=$GEMINI_MODEL, timeout=${AGENT_TIMEOUT}s, web_search=disabled) ==="
      extra_run_args=()
      if [ "$label" = "mock-c" ]; then
        extra_run_args=(--target-source-path "$AI_ROOT/smoke_mockc/mock-c-src")
      fi

      set +e
      "$OSS_CRS" run \
        --compose-file "$COMPOSE" \
        --work-dir "$WORK_DIR" \
        --fuzz-proj-path "$proj" \
        --target-harness "$harness" \
        --pov "$pov" \
        --timeout "$RUN_TIMEOUT" \
        --run-id "$safe_run_id" \
        "${extra_run_args[@]}"
      run_rc=$?
      set -e
    fi

    run_dir="$(find "$WORK_DIR/crs_compose" -maxdepth 4 -type d \( -name "${safe_run_id}-*" -o -name "${run_id}-*" -o -name "${safe_run_id}" -o -name "${run_id}" \) 2>/dev/null | head -n 1 || true)"
    meta_found=""
    diff_found=""
    stderr_log=""
    if [ -n "$run_dir" ]; then
      meta_found="$(find "$run_dir" -maxdepth 1 -name "meta.json" -type f 2>/dev/null | head -n 1 || true)"
      diff_found="$(find "$run_dir/EXCHANGE_DIR" -name "*.diff" -type f 2>/dev/null | head -n 1 || true)"
      stderr_log="$(find "$run_dir" \( -path "*/logs/*/*/docker-compose.stdout.log" -o -path "*/services/crs-gemini-cli_patcher.stdout.log" \) -type f 2>/dev/null | head -n 1 || true)"
    fi

    if [ "$SYNC_ONLY" = "1" ] && [ -z "$meta_found" ] && [ -z "$diff_found" ]; then
      if [ -n "$UNRUN_NOTE" ]; then
        unrun_reason="unrun: ${UNRUN_NOTE}"
      else
        continue
      fi
    fi

    patch_rel=""
    if [ -n "$diff_found" ]; then
      cp "$diff_found" "$OUT_DIR/$label/${run_id}.diff"
      patch_rel="${label}/${run_id}.diff"
    fi

    python3 - "$MANIFEST_JSON" "$label" "$run_id" "$patch_rel" "$vkind" "$vbsrc" "$pov" "$MOCK_HARNESS" "$MOCK_HUGE_POV" "$GEMINI_MODEL" "$run_rc" "$meta_found" "$stderr_log" "$unrun_reason" << 'PY'
import json, re, sys
from pathlib import Path

(
    manifest_path, target, run_id, patch_rel, vkind, vbsrc,
    pov, mock_harness, mock_huge_pov, default_model, run_rc_s, meta_path, log_path, unrun_reason
) = sys.argv[1:15]

mp = Path(manifest_path)
rows = json.loads(mp.read_text(encoding="utf-8")) if mp.exists() else []
meta = json.loads(Path(meta_path).read_text(encoding="utf-8")) if meta_path and Path(meta_path).is_file() else {}
llm = (meta.get("totals") or {}).get("llm") or {}
log_txt = Path(log_path).read_text(encoding="utf-8", errors="replace") if log_path and Path(log_path).is_file() else ""

m_model = re.search(r"\[agent\.gemini_cli\]\s+INFO\s+GEMINI_MODEL:\s*(\S+)", log_txt)
actual_model = m_model.group(1) if m_model else default_model

if unrun_reason:
    status = unrun_reason
elif patch_rel:
    status = "patch_produced"
elif "timed out" in log_txt.lower() or int(run_rc_s) == 124:
    status = "timeout"
elif int(run_rc_s) != 0:
    status = "error"
else:
    status = "no_patch"

row = {
    "target": target,
    "run_id": run_id,
    "patch": patch_rel or None,
    "target_kind": vkind,
    "base_src": vbsrc,
    "povs": [pov, mock_huge_pov] if target == "mock-c" else [pov],
    "crs": "crs-gemini-cli",
    "model": actual_model if not unrun_reason else None,
    "web_search_disabled": True,
    "status": status,
    "exit_code": None if unrun_reason else int(run_rc_s),
    "cost_usd": llm.get("credits_used"),
    "prompt_tokens": llm.get("prompt_tokens"),
    "completion_tokens": llm.get("completion_tokens"),
    "split": "held_out",
}
if target == "mock-c":
    row["harness_c"] = mock_harness
    row["extra_compile_args"] = ["-fsanitize=fuzzer"]
elif target == "hiredis-1.0.2-a":
    row["target_bug_schedules"] = ["overflow_cleanup"]
elif target == "expat-2.4.8-a":
    row["target_bug_schedules"] = ["chunked_default_boundary"]

# Replace existing entry if same run_id is re-run
rows = [r for r in rows if r.get("run_id") != run_id]
rows.append(row)
mp.write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
print(f"[batch] recorded {run_id}: status={status} model={row['model']} patch={patch_rel or 'none'} cost={row['cost_usd']}")
PY

    if [ "$SYNC_ONLY" != "1" ]; then
      sleep "$SLEEP_BETWEEN"
    fi
  done
done

echo "=== Batch complete: $MANIFEST_JSON ==="
