#!/usr/bin/env bash
# Trivy 0.76.2 misconfiguration scan (Terraform, CloudFormation, Kubernetes, Dockerfile)
# with the checks built into this release, never a newer bundle from upstream.
# Usage: iac.sh <source_dir> <out_dir>
set -euo pipefail
# shellcheck source=../common.sh
source "$(dirname "$0")/../common.sh"
src="$1"; out="$2"
require_version trivy "0.76.2"
trivy config --skip-check-update --cache-backend memory --format sarif \
  --output "$out/results.sarif" --quiet "$src"
