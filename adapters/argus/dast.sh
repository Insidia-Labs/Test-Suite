#!/usr/bin/env bash
# Argus (insidia CLI) against a live URL: one L1 scan, SARIF to the out folder.
# Usage: dast.sh <target_url> <out_dir>
set -euo pipefail
# shellcheck source=../common.sh
source "$(dirname "$0")/../common.sh"
url="$1"; out="$2"
require_version insidia "1.0.0"
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
cd "$work"
# Argus defaults a URL target to POST; a crawlable web app is read with GET.
python3 -I "$here/config.py" "$url" "${ITS_ARGUS_KIND:-web}" "${ITS_ARGUS_METHOD:-GET}" "${ITS_INPUT_DIR:-}"
set +e; insidia scan --policy L1 --json --yes > "$out/argus-scan.json"; code=$?; set -e
# Argus exit codes: 0 policy passed, 1 a check found a problem, 2 incomplete or error,
# 130 cancelled.
if [[ "$code" == 2 ]] && python3 -I "$here/finished.py" "$out/argus-scan.json"; then
  code=0
fi
finished_if "$code" 0 1
runs=(.insidia/runs/*/)  # the work folder is new, so it holds this scan's run only
run=${runs[0]}
cp "$run/results.sarif" "$out/results.sarif"
cp "$run/findings.json" "$out/argus-findings.json" 2>/dev/null || true
cp "$run/benchmark.json" "$out/argus-benchmark.json" 2>/dev/null || true
