#!/usr/bin/env bash
# ZAP 2.17.0 (container): spider, passive and active scan, SARIF report.
# Usage: dast.sh <target_url> <out_dir>
set -euo pipefail
url="$1"; out="$2"
image="${IBENCH_TOOL_IMAGE:?the harness passes the image pinned in tool.yaml}"
python3 -I "$(dirname "$0")/plan.py" "$url" "$out/plan.yaml" "${IBENCH_WALL_SECONDS:-3600}" "${IBENCH_INPUT_DIR:-}"
# Runs join the target's edge network and reach it through its gateway. `ibench
# check-adapter` against a URL you give has no target network, so it uses the host's.
network="${IBENCH_DOCKER_NETWORK:-host}"
docker run --rm --network "$network" -v "$out":/zap/wrk:rw "$image" zap.sh -cmd -autorun /zap/wrk/plan.yaml
# ZAP's sarif-json template appends .json to the report name.
if [ -s "$out/results.sarif.json" ]; then mv "$out/results.sarif.json" "$out/results.sarif"; fi
test -s "$out/results.sarif"
