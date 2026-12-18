#!/usr/bin/env bash
set -euo pipefail

mkdir -p /work/build /work/output/povs /work/output/patches /work/output/reports /work/output/bug-candidates /work/verify /work/logs
export PYTHONUNBUFFERED=1

rc=0
python3 -m streamguard.verifier \
  --mode oss-crs \
  --work-dir /work \
  --builder-name default-build \
  --out /work/output/reports/all_verdicts.json || rc=$?

echo "[streamguard] verifier exited with code ${rc}" >&2
if [ ! -f /work/output/reports/all_verdicts.json ] || [ "${rc}" -gt 2 ]; then
  exit "${rc:-1}"
fi
exit 0
