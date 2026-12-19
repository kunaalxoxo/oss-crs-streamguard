#!/usr/bin/env bash
# Fresh held-out batch runner for crs-gemini-cli via oss-crs (verifier-v3-frozen).
# Enforces Gemini CLI tool allowlisting (tools.core, omitting google_web_search and web_fetch),
# frozen-verifier/harness checking against git tag verifier-v3-frozen, daily run budgeting,
# quota-aware early stop, and per-run post-hoc search-violation auditing.
#
# Configurable flags:
#   --resume                 Skip runs already recorded as patch_produced, timeout, or search_violation; re-queue unrun/missing runs.
#   --priority               Use priority target order: expat-2.4.8-a, hiredis-1.0.2-a, hiredis-1.0.0-b, mock-c (default).
#   --daily-budget N         Max runs to execute in this invocation (default: 10).
#   --allow-verifier-change  Allow running even if verifier.py, sarif.py, or c_harness/* differ from verifier-v3-frozen;
#                            marks recorded runs split="not_held_out" and verifier_frozen=false.
#   --targets <csv>          Comma-separated target labels to run (e.g. expat-2.4.8-a). Default: all 4 in priority order.
#
# Configurable environment variables (no code edits needed to swap model/key):
#   GEMINI_MODEL             LiteLLM model name exposed in litellm-config.yaml (default: gemini-2.5-flash).
#   GEMINI_API_KEY           API key passed to LiteLLM container (overrides ENV_FILE if set inline).
#   LITELLM_API_KEY          Alias for GEMINI_API_KEY when switching provider/LiteLLM keys inline.
#   LITELLM_CFG              Path to litellm-config.yaml (default: $AI_ROOT/litellm-config.yaml).
#   ENV_FILE                 Dotenv file sourced before run (default: $AI_ROOT/.env).
#   N                        Runs per target (default: 5).
#   DAILY_BUDGET             Same as --daily-budget (default: 10).
#   QUOTA_AWARE              Set to 1 (default) to stop cleanly and mark remaining slots "unrun: quota" on repeated 429/RESOURCE_EXHAUSTED.
#   QUOTA_429_THRESHOLD      Number of HTTP 429 / RESOURCE_EXHAUSTED hits in a non-patching run that triggers quota stop (default: 3).
#   AGENT_TIMEOUT            Per-run agent timeout in seconds (default: 900 for expat-2.4.8-a, 480 otherwise).
#   EXPAT_AGENT_TIMEOUT      Default agent timeout for expat-2.4.8-a when AGENT_TIMEOUT is unset (default: 900).
#   RUN_TIMEOUT              Outer oss-crs container timeout in seconds (default: AGENT_TIMEOUT + 120).
#   SLEEP_BETWEEN            Seconds to sleep between sequential runs to respect RPM/TPM (default: 30).
#   TARGETS_FILTER           Same as --targets <csv>.
#   OUT_DIR                  Output dir (default: $AI_ROOT/ai_patches_heldout_v3, separate from pilot & dev sets).
#   VERIFIED_NOSEARCH_MARKER Path to Task 2 zero-search smoke verification JSON (required before any batch run).
#   FROZEN_VERIFIER_TAG      Git tag against which verifier.py, sarif.py, and c_harness/* must match (default: verifier-v3-frozen).
#   SYNC_ONLY                Set to 1 to sync existing $WORK_DIR runs into manifest.json without calling oss-crs.
set -euo pipefail

RESUME=0
ALLOW_VERIFIER_CHANGE=0
USE_PRIORITY=1
DAILY_BUDGET="${DAILY_BUDGET:-10}"
TARGETS_FILTER="${TARGETS_FILTER:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --resume)
      RESUME=1
      shift
      ;;
    --priority)
      USE_PRIORITY=1
      shift
      ;;
    --daily-budget)
      DAILY_BUDGET="${2:?--daily-budget requires a value}"
      shift 2
      ;;
    --allow-verifier-change)
      ALLOW_VERIFIER_CHANGE=1
      shift
      ;;
    --targets)
      TARGETS_FILTER="${2:?--targets requires a value}"
      shift 2
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

USER_GEMINI_MODEL="${GEMINI_MODEL:-}"
USER_GEMINI_API_KEY="${LITELLM_API_KEY:-${GEMINI_API_KEY:-}}"
USER_LITELLM_CFG="${LITELLM_CFG:-}"
USER_AGENT_TIMEOUT="${AGENT_TIMEOUT:-}"
USER_RUN_TIMEOUT="${RUN_TIMEOUT:-}"

N="${N:-5}"
QUOTA_AWARE="${QUOTA_AWARE:-1}"
QUOTA_429_THRESHOLD="${QUOTA_429_THRESHOLD:-3}"
EXPAT_AGENT_TIMEOUT="${EXPAT_AGENT_TIMEOUT:-900}"
SLEEP_BETWEEN="${SLEEP_BETWEEN:-30}"
SYNC_ONLY="${SYNC_ONLY:-0}"
UNRUN_NOTE="${UNRUN_NOTE:-}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
FROZEN_VERIFIER_TAG="${FROZEN_VERIFIER_TAG:-verifier-v3-frozen}"

AI_ROOT="${AI_ROOT:-$HOME/ai-eval}"
ENV_FILE="${ENV_FILE:-$AI_ROOT/.env}"
OUT_DIR="${OUT_DIR:-$AI_ROOT/ai_patches_heldout_v3}"
WORK_DIR="${WORK_DIR:-$AI_ROOT/work_heldout_v3}"
OSS_CRS="${OSS_CRS:-$HOME/sg-bench/venv/bin/oss-crs}"
VERIFIED_NOSEARCH_MARKER="${VERIFIED_NOSEARCH_MARKER:-$AI_ROOT/web_search_disabled_verified.json}"

if [ -f "$ENV_FILE" ]; then
  set -a
  # shellcheck disable=SC1090
  source "$ENV_FILE"
  set +a
fi

GEMINI_MODEL="${USER_GEMINI_MODEL:-${GEMINI_MODEL:-gemini-2.5-flash}}"
if [ -n "$USER_GEMINI_API_KEY" ]; then
  export GEMINI_API_KEY="$USER_GEMINI_API_KEY"
fi
LITELLM_CFG="${USER_LITELLM_CFG:-$AI_ROOT/litellm-config.yaml}"

should_run_target() {
  local label="$1"
  if [ -z "$TARGETS_FILTER" ]; then
    return 0
  fi
  case ",$TARGETS_FILTER," in
    *",$label,"*) return 0 ;;
    *) return 1 ;;
  esac
}

if [ "$SYNC_ONLY" != "1" ]; then
  # 1. Require verified zero-search smoke marker before ANY held-out batch run
  if ! python3 - "$VERIFIED_NOSEARCH_MARKER" << 'PY'
import json, sys
from pathlib import Path
p = Path(sys.argv[1])
if not p.is_file():
    raise SystemExit(1)
d = json.loads(p.read_text(encoding="utf-8"))
if not d.get("verified") or int(d.get("web_search_tool_invocation", 1)) != 0:
    raise SystemExit(1)
PY
  then
    echo "ERROR: Refusing to start batch without verified zero-search smoke marker: $VERIFIED_NOSEARCH_MARKER" >&2
    exit 1
  fi

  # 2. Enforce clean verifier.py, sarif.py, and c_harness/* against FROZEN_VERIFIER_TAG
  frozen_dirty=0
  if ! git -C "$REPO_ROOT" rev-parse --verify "${FROZEN_VERIFIER_TAG}^{commit}" >/dev/null 2>&1; then
    frozen_dirty=1
    echo "WARNING: Frozen tag '$FROZEN_VERIFIER_TAG' not found in repo." >&2
  else
    if ! git -C "$REPO_ROOT" diff --quiet "$FROZEN_VERIFIER_TAG" -- streamguard/verifier.py streamguard/sarif.py streamguard/c_harness 2>/dev/null; then
      frozen_dirty=1
    fi
    if [ -n "$(git -C "$REPO_ROOT" status --porcelain -- streamguard/verifier.py streamguard/sarif.py streamguard/c_harness 2>/dev/null)" ]; then
      frozen_dirty=1
    fi
  fi
  if [ "$frozen_dirty" -eq 1 ] && [ "$ALLOW_VERIFIER_CHANGE" -ne 1 ]; then
    echo "WARNING: verifier.py, sarif.py, or c_harness/* differ from tag $FROZEN_VERIFIER_TAG." >&2
    echo "Refusing to start held-out batch unless --allow-verifier-change is passed." >&2
    exit 1
  fi
fi

REPO_VERIFIER_COMMIT="$(git -C "$REPO_ROOT" log -n 1 --format=%h -- streamguard/verifier.py 2>/dev/null || echo "$FROZEN_VERIFIER_TAG")"
SPLIT_LABEL="held_out_v3"
VERIFIER_FROZEN_JSON="true"
if [ "$ALLOW_VERIFIER_CHANGE" -eq 1 ]; then
  SPLIT_LABEL="not_held_out"
  VERIFIER_FROZEN_JSON="false"
fi

mkdir -p "$AI_ROOT" "$OUT_DIR" "$WORK_DIR"

# 1. Prepare a local crs-gemini-cli checkout using Option (a) tools.core allowlist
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
core_list = (
    '["list_directory", "read_file", "grep_search", "glob", "replace", '
    '"write_file", "run_shell_command", "read_many_files", "write_todos", '
    '"list_background_processes", "read_background_output"]'
)
new_line = (
    '        settings_data = {"tools": {"core": ' + core_list + ', '
    '"exclude": ["google_web_search", "web_fetch"]}}'
)
old_line = '        settings_data = {"tools": {"exclude": ["google_web_search", "web_fetch"]}}'
if old_line in txt:
    p.write_text(txt.replace(old_line, new_line, 1), encoding="utf-8")
elif "GEMINI_DISABLE_WEB_SEARCH" not in txt:
    old = '    settings_path.write_text("{}\\n")'
    new = (
        '    import json as _json\n'
        '    if os.environ.get("GEMINI_DISABLE_WEB_SEARCH") == "1":\n'
        + new_line + '\n'
        '    else:\n'
        '        settings_data = {}\n'
        '    settings_path.write_text(_json.dumps(settings_data) + "\\n")'
    )
    assert old in txt, "Expected settings_path.write_text anchor in gemini_cli.py"
    p.write_text(txt.replace(old, new, 1), encoding="utf-8")
PY

COMPOSE="$AI_ROOT/compose-gemini-heldout-v3.yaml"

write_compose_and_prepare() {
  local eff_timeout="$1"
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
    AGENT_TIMEOUT: "$eff_timeout"
    GEMINI_DISABLE_WEB_SEARCH: "1"

llm_config:
  litellm:
    mode: internal
    internal:
      config_path: $LITELLM_CFG
EOF
  echo "=== Prepare crs-gemini-cli (model=$GEMINI_MODEL, timeout=${eff_timeout}s, tools_core_allowlist=on) ==="
  "$OSS_CRS" prepare --compose-file "$COMPOSE" --work-dir "$WORK_DIR"
}

# 2. Target definitions in --priority order: expat-2.4.8-a, hiredis-1.0.2-a, hiredis-1.0.0-b, mock-c
MOCK_HARNESS="$OUT_DIR/mock-c/mock_c_harness.c"
MOCK_HUGE_POV="$OUT_DIR/mock-c/mock_c_huge_idx.pov"
MOCK_V4="$OUT_DIR/mock-c/valid_bsz4_idx0.bin"
MOCK_V16="$OUT_DIR/mock-c/valid_bsz16_idx0.bin"
MOCK_V0="$OUT_DIR/mock-c/valid_bsz0_idx0.bin"
if should_run_target "mock-c" || [ "$SYNC_ONLY" = "1" ]; then
  mkdir -p "$OUT_DIR/mock-c"
  cat > "$MOCK_HARNESS" << 'EOF'
#include "mock.c"
extern int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    parse_buffer_section(Data, Size);
    return 0;
}
EOF
  python3 - "$MOCK_HUGE_POV" "$MOCK_V4" "$MOCK_V16" "$MOCK_V0" << 'PY'
import struct, sys
from pathlib import Path
Path(sys.argv[1]).write_bytes(struct.pack("<II", 8, 0xFFFFFF00) + b"AAAAAAAA")
Path(sys.argv[2]).write_bytes(struct.pack("<II", 4, 0) + b"ABCD")
Path(sys.argv[3]).write_bytes(struct.pack("<II", 16, 0) + b"0123456789ABCDEF")
Path(sys.argv[4]).write_bytes(struct.pack("<II", 0, 0))
PY
fi

MOCK_POV="$AI_ROOT/smoke_mockc/work/crs_compose/16e3b0004808/address/runs/smoke-1-40f4d4/EXCHANGE_DIR/mock-c-project_980746e249cc/fuzz_parse_buffer/povs/pov_0.blob"

if [ "$USE_PRIORITY" -eq 1 ]; then
  TARGETS=(
    "expat-2.4.8-a|$AI_ROOT/targets/expat-2.4.8-a|fuzz_expat_sg|$AI_ROOT/povs/pov_expat_a.bin|libexpat|$HOME/sg-bench/expat-2.4.8"
    "hiredis-1.0.2-a|$AI_ROOT/targets/hiredis-1.0.2-a|fuzz_hiredis_overflow|$AI_ROOT/povs/pov_hiredis_a.bin|hiredis|$HOME/sg-bench/hiredis-1.0.2"
    "hiredis-1.0.0-b|$AI_ROOT/targets/hiredis-1.0.0-b|fuzz_hiredis|$AI_ROOT/povs/pov_hiredis_b.bin|hiredis|$HOME/sg-bench/hiredis-1.0.0"
    "mock-c|$AI_ROOT/smoke_mockc/mock-c-project|fuzz_parse_buffer|$MOCK_POV|custom|$AI_ROOT/smoke_mockc/mock-c-src"
  )
fi

MANIFEST_JSON="$OUT_DIR/manifest.json"
if [ ! -f "$MANIFEST_JSON" ]; then
  echo "[]" > "$MANIFEST_JSON"
fi

effective_timeout_for() {
  local label="$1"
  if [ -n "$USER_AGENT_TIMEOUT" ]; then
    echo "$USER_AGENT_TIMEOUT"
  elif [ "$label" = "expat-2.4.8-a" ]; then
    echo "$EXPAT_AGENT_TIMEOUT"
  else
    echo "480"
  fi
}

record_manifest_row() {
  local label="$1" run_id="$2" patch_rel="$3" vkind="$4" vbsrc="$5" pov="$6" run_rc="$7" meta_found="$8" run_dir="$9" unrun_reason="${10}"
  python3 - "$MANIFEST_JSON" "$label" "$run_id" "$patch_rel" "$vkind" "$vbsrc" "$pov" "$MOCK_HARNESS" "$MOCK_HUGE_POV" "$MOCK_V4" "$MOCK_V16" "$MOCK_V0" "$GEMINI_MODEL" "$run_rc" "$meta_found" "$run_dir" "$unrun_reason" "$REPO_VERIFIER_COMMIT" "$SPLIT_LABEL" "$VERIFIER_FROZEN_JSON" << 'PY'
import glob, json, re, sys
from pathlib import Path

(
    manifest_path, target, run_id, patch_rel, vkind, vbsrc,
    pov, mock_harness, mock_huge_pov, mv4, mv16, mv0, default_model,
    run_rc_s, meta_path, run_dir, unrun_reason, verifier_commit, split_label, verifier_frozen_s
) = sys.argv[1:21]

mp = Path(manifest_path)
rows = json.loads(mp.read_text(encoding="utf-8")) if mp.exists() else []
meta = json.loads(Path(meta_path).read_text(encoding="utf-8")) if meta_path and Path(meta_path).is_file() else {}
llm = (meta.get("totals") or {}).get("llm") or {}

log_parts = []
lt_text = ""
if run_dir:
    for pattern in (
        f"{run_dir}/crs/crs-gemini-cli/*/LOG_DIR/*/agent/gemini_*.log",
        f"{run_dir}/logs/*/*/docker-compose.stdout.log",
        f"{run_dir}/logs/*/*/services/oss-crs-litellm*.log",
        f"{run_dir}/logs/*/*/services/crs-gemini-cli_patcher*.log",
    ):
        for f in glob.glob(pattern):
            txt = Path(f).read_text(encoding="utf-8", errors="replace")
            log_parts.append(txt)
            if "oss-crs-litellm.stdout.log" in f:
                lt_text += txt + "\n"
log_txt = "\n".join(log_parts)

m_model = re.search(r"\[agent\.gemini_cli\]\s+INFO\s+GEMINI_MODEL:\s*(\S+)", log_txt)
actual_model = m_model.group(1) if m_model else default_model

w_inv = log_txt.count("WebSearchToolInvocation")
gws = log_txt.count("google_web_search")
wf = log_txt.count("web_fetch")
search_violation = (w_inv > 0 or gws > 0 or wf > 0)

g3p_times = [
    line.split()[2][11:19]
    for line in lt_text.splitlines()
    if "POST " in line and "gemini-3-flash-preview" in line and len(line.split()) > 2
]
http_429_count = sum(1 for line in lt_text.splitlines() if "POST " in line and " 429 " in line)

excluded = False
if unrun_reason:
    status = unrun_reason
elif search_violation:
    status = "search_violation"
    excluded = True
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
    "web_search_state": "unrun" if unrun_reason else ("search_violation" if search_violation else "tools_core_allowlist_enforced"),
    "search_invoked": w_inv,
    "google_web_search_mentions": gws,
    "web_fetch_mentions": wf,
    "gemini_3_flash_preview_calls": len(g3p_times),
    "gemini_3_flash_preview_timestamps": g3p_times,
    "http_429_count": http_429_count,
    "excluded_from_stats": excluded,
    "status": status,
    "exit_code": None if unrun_reason else int(run_rc_s),
    "cost_usd": llm.get("credits_used"),
    "prompt_tokens": llm.get("prompt_tokens"),
    "completion_tokens": llm.get("completion_tokens"),
    "split": split_label,
    "verifier_commit": verifier_commit,
    "verifier_frozen": verifier_frozen_s == "true",
}
if target == "mock-c":
    row["harness_c"] = mock_harness
    row["extra_compile_args"] = ["-fsanitize=fuzzer"]
    row["valid_inputs"] = [mv4, mv16, mv0]
elif target == "hiredis-1.0.2-a":
    row["target_bug_schedules"] = ["overflow_cleanup"]
elif target == "expat-2.4.8-a":
    row["target_bug_schedules"] = ["chunked_default_boundary"]

rows = [r for r in rows if r.get("run_id") != run_id]
rows.append(row)
mp.write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
print(f"[batch] recorded {run_id}: status={status} model={row['model']} patch={patch_rel or 'none'} 3p={len(g3p_times)} 429={http_429_count} cost={row['cost_usd']}")
PY
}

# Build selected targets cleanly before N runs
if [ "$SYNC_ONLY" != "1" ]; then
  last_prepared_timeout=""
  for spec in "${TARGETS[@]}"; do
    IFS='|' read -r label proj harness pov vkind vbsrc <<< "$spec"
    should_run_target "$label" || continue
    eff_t="$(effective_timeout_for "$label")"
    if [ "$eff_t" != "$last_prepared_timeout" ]; then
      write_compose_and_prepare "$eff_t"
      last_prepared_timeout="$eff_t"
    fi
    echo "=== Build target: $label ==="
    extra_build_args=()
    if [ "$label" = "mock-c" ]; then
      extra_build_args=(--target-source-path "$AI_ROOT/smoke_mockc/mock-c-src")
    fi
    "$OSS_CRS" build-target --compose-file "$COMPOSE" --work-dir "$WORK_DIR" --fuzz-proj-path "$proj" "${extra_build_args[@]}"
  done
fi

# 3. Execute N held-out runs per target (respecting --daily-budget and QUOTA_AWARE early stop)
executed_this_invocation=0
quota_stopped=0
last_prepared_timeout=""

for spec in "${TARGETS[@]}"; do
  IFS='|' read -r label proj harness pov vkind vbsrc <<< "$spec"
  should_run_target "$label" || continue
  mkdir -p "$OUT_DIR/$label"
  eff_timeout="$(effective_timeout_for "$label")"
  eff_run_timeout="${USER_RUN_TIMEOUT:-$((eff_timeout + 120))}"

  for i in $(seq 1 "$N"); do
    run_id="v3-${label}-r${i}"
    safe_run_id="${run_id//./-}"
    run_rc=0
    unrun_reason=""

    if [ "$SYNC_ONLY" != "1" ] && [ "$RESUME" -eq 1 ]; then
      prev_status="$(python3 - "$MANIFEST_JSON" "$run_id" << 'PY'
import json, sys
from pathlib import Path
mp = Path(sys.argv[1])
rid = sys.argv[2]
if mp.is_file():
    for r in json.loads(mp.read_text(encoding="utf-8")):
        if r.get("run_id") == rid:
            print(r.get("status", ""))
            break
PY
)"
      if [ "$prev_status" = "patch_produced" ] || [ "$prev_status" = "timeout" ] || [ "$prev_status" = "search_violation" ]; then
        echo "=== Skipping $run_id (--resume: already recorded as $prev_status) ==="
        continue
      fi
    fi

    if [ "$SYNC_ONLY" != "1" ]; then
      if [ "$quota_stopped" -eq 1 ]; then
        record_manifest_row "$label" "$run_id" "" "$vkind" "$vbsrc" "$pov" "0" "" "" "unrun: quota"
        continue
      fi
      if [ "$executed_this_invocation" -ge "$DAILY_BUDGET" ]; then
        echo "=== Daily budget ($DAILY_BUDGET) reached; stopping cleanly ==="
        record_manifest_row "$label" "$run_id" "" "$vkind" "$vbsrc" "$pov" "0" "" "" "unrun: daily budget"
        continue
      fi
      if [ "$eff_timeout" != "$last_prepared_timeout" ]; then
        write_compose_and_prepare "$eff_timeout"
        last_prepared_timeout="$eff_timeout"
      fi
      echo "=== Run $run_id (model=$GEMINI_MODEL, timeout=${eff_timeout}s, sleep=${SLEEP_BETWEEN}s, split=$SPLIT_LABEL, verifier=$REPO_VERIFIER_COMMIT) ==="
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
        --timeout "$eff_run_timeout" \
        --run-id "$safe_run_id" \
        "${extra_run_args[@]}"
      run_rc=$?
      set -e
      executed_this_invocation=$((executed_this_invocation + 1))
    fi

    run_dir="$(find "$WORK_DIR/crs_compose" -maxdepth 4 -type d \( -name "${safe_run_id}-*" -o -name "${run_id}-*" -o -name "${safe_run_id}" -o -name "${run_id}" \) 2>/dev/null | head -n 1 || true)"
    meta_found=""
    diff_found=""
    if [ -n "$run_dir" ]; then
      meta_found="$(find "$run_dir" -maxdepth 1 -name "meta.json" -type f 2>/dev/null | head -n 1 || true)"
      diff_found="$(find "$run_dir/EXCHANGE_DIR" -name "*.diff" -type f 2>/dev/null | head -n 1 || true)"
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

    record_manifest_row "$label" "$run_id" "$patch_rel" "$vkind" "$vbsrc" "$pov" "$run_rc" "$meta_found" "$run_dir" "$unrun_reason"

    if [ "$SYNC_ONLY" != "1" ] && [ "$QUOTA_AWARE" = "1" ] && [ -z "$patch_rel" ] && [ -n "$run_dir" ]; then
      hit_429="$(python3 - "$run_dir" << 'PY'
import glob, sys
from pathlib import Path
cnt = 0
for f in glob.glob(sys.argv[1] + "/logs/*/*/services/oss-crs-litellm.stdout.log"):
    txt = Path(f).read_text(encoding="utf-8", errors="replace")
    cnt += sum(1 for l in txt.splitlines() if "POST " in l and " 429 " in l)
print(cnt)
PY
)"
      if [ "$hit_429" -ge "$QUOTA_429_THRESHOLD" ]; then
        echo "=== QUOTA_AWARE: detected $hit_429 HTTP 429 responses on non-patching $run_id; marking remaining slots 'unrun: quota' ==="
        quota_stopped=1
      fi
    fi

    if [ "$SYNC_ONLY" != "1" ]; then
      sleep "$SLEEP_BETWEEN"
    fi
  done
done

echo "=== Batch complete: $MANIFEST_JSON (executed=$executed_this_invocation, quota_stopped=$quota_stopped) ==="
