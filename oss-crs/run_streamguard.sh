#!/usr/bin/env bash
set -euo pipefail

mkdir -p /work/build /work/output/povs /work/output/patches /work/output/reports /work/fetch/patches
libCRS register-log-dir /work/logs || mkdir -p /work/logs
libCRS download-build-output build /work/build || true
if [ ! -d /work/src ]; then
  libCRS download-build-output src /work/src || libCRS download-source target-source /work/src || mkdir -p /work/src
fi

libCRS register-submit-dir pov /work/output/povs --log /work/logs/submit_pov.log || true
libCRS register-submit-dir patch /work/output/patches --log /work/logs/submit_patch.log || true

python3 -m streamguard.ast_leak_check /work/src --json > /work/output/reports/ast_leak_scan.json || true
libCRS submit report /work/output/reports/ast_leak_scan.json || true

if [ -n "${OSS_CRS_TARGET_HARNESS:-}" ] && [ -x "/work/build/${OSS_CRS_TARGET_HARNESS}" ]; then
  mkdir -p /work/corpus
  "/work/build/${OSS_CRS_TARGET_HARNESS}" -max_total_time=15 -artifact_prefix=/work/output/povs/ /work/corpus >/work/logs/fuzzer.log 2>&1 || true
  for f in /work/output/povs/*; do
    [ -f "$f" ] && libCRS submit pov "$f" || true
  done
fi

if compgen -G "/work/fetch/patches/*.diff" > /dev/null; then
  for patch in /work/fetch/patches/*.diff; do
    base="$(basename "$patch" .diff)"
    mkdir -p "/work/verify/$base"
    if python3 -m streamguard.verifier --src /work/src --patch "$patch" --out "/work/verify/$base/report.json"; then
      cp "$patch" "/work/output/patches/${base}.diff"
    fi
    libCRS submit report "/work/verify/$base/report.json" || true
  done
fi
