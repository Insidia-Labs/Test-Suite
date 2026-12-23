#!/usr/bin/env bash
# ZAP 2.17.0 (container): spider, passive and active scan, SARIF report.
# The ZAP container uses host networking only to reach the 127.0.0.1 gateway.
# Usage: dast.sh <target_url> <out_dir>
set -euo pipefail
url="$1"; out="$2"
image="zaproxy/zap-stable:2.17.0@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af"
python3 -I "$(dirname "$0")/plan.py" "$url" "$out/plan.yaml" "${ITS_WALL_SECONDS:-3600}" "${ITS_INPUT_DIR:-}"
docker run --rm --network host -v "$out":/zap/wrk:rw "$image" zap.sh -cmd -autorun /zap/wrk/plan.yaml
# ZAP's sarif-json template appends .json to the report name.
if [ -s "$out/results.sarif.json" ]; then mv "$out/results.sarif.json" "$out/results.sarif"; fi
test -s "$out/results.sarif"
