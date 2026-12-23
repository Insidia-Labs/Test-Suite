#!/usr/bin/env bash
# ZAP 2.17.0 (container): spider, passive and active scan, SARIF report.
# The ZAP container uses host networking only to reach the 127.0.0.1 gateway.
# Usage: dast.sh <target_url> <out_dir>
set -euo pipefail
url="$1"; out="$2"
image="${IBENCH_TOOL_IMAGE:?the harness passes the image pinned in tool.yaml}"
python3 -I "$(dirname "$0")/plan.py" "$url" "$out/plan.yaml" "${IBENCH_WALL_SECONDS:-3600}" "${IBENCH_INPUT_DIR:-}"
docker run --rm --network host -v "$out":/zap/wrk:rw "$image" zap.sh -cmd -autorun /zap/wrk/plan.yaml
# ZAP's sarif-json template appends .json to the report name.
if [ -s "$out/results.sarif.json" ]; then mv "$out/results.sarif.json" "$out/results.sarif"; fi
test -s "$out/results.sarif"
