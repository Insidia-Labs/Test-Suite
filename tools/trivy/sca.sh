#!/usr/bin/env bash
# Trivy 0.76.2 dependency scan, on a vulnerability database pinned by digest (the
# upstream rebuilds it every few hours). It is downloaded once into the tool-data folder;
# the scan itself makes no network requests.
# Usage: sca.sh <source_dir> <out_dir>
set -euo pipefail
# shellcheck source=../common.sh
source "$(dirname "$0")/../common.sh"
src="$1"; out="$2"
require_version trivy "0.76.2"
db="ghcr.io/aquasecurity/trivy-db:2@sha256:6739084145db81dc3cdaafe58ffabaa4792f7e1db6e5c21f58c65111c6c50664"  # 2026-12-23
cache="${IBENCH_TOOL_DATA:?IBENCH_TOOL_DATA is not set}/trivy-db-${db##*:}"
if [[ ! -f "$cache/db/trivy.db" ]]; then
  trivy image --download-db-only --db-repository "$db" --cache-dir "$cache" --quiet
fi
# A memory scan cache, so a read-only database (sealed runs) is enough.
trivy fs --scanners vuln --cache-dir "$cache" --cache-backend memory --skip-db-update \
  --skip-java-db-update --offline-scan --format sarif --output "$out/results.sarif" --quiet "$src"
