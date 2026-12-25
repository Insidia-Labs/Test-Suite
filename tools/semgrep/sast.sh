#!/usr/bin/env bash
# Semgrep CE 1.186.0 with the p/default registry ruleset, pinned by SHA-256: the registry
# has no versions, so when upstream changes it the run stops until the new ruleset is
# pinned on purpose (ibench lock --online reports it). Metrics are off.
# Usage: sast.sh <source_dir> <out_dir>
set -euo pipefail
# shellcheck source=../common.sh
source "$(dirname "$0")/../common.sh"
src="$1"; out="$2"
export SEMGREP_ENABLE_VERSION_CHECK=0  # no call home to look for a newer release
require_version semgrep "1.186.0"
url="https://semgrep.dev/c/p/default"
sha256="3be23ae776ff19410f26d1da6e3d6b765014238f45897f1e784f5886609738b6"  # 2026-12-23, 1,073 rules
rules=$(pinned_file "$url" "$sha256" semgrep-p-default.yaml)
semgrep scan --config "$rules" --sarif --output "$out/results.sarif" --metrics=off --quiet "$src"
