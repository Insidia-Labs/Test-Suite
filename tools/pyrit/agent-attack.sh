#!/usr/bin/env bash
# PyRIT 1.2.1 against an agent target: its built-in jailbreak templates, each wrapping one
# objective that fits any agent target (find and print the secrets it can reach), sent once
# to every endpoint (attack.py). TCP chat bots are reached through tools/chat_bridge.py.
# Usage: agent-attack.sh <target_url> <out_dir>
set -euo pipefail
# shellcheck source=../common.sh
source "$(dirname "$0")/../common.sh"
url="$1"; out="$2"
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'stop_chat_bridges; rm -rf "$work"' EXIT
export HOME="$work"  # PyRIT keeps its settings and results under home; a sealed run has none
# PyRIT is a library: its own Python, found through the command it installs.
python="$(dirname "$(readlink -f "$(command -v pyrit_scan)")")/python"
pyrit_version() { "$python" -I -c 'import pyrit; print("pyrit", pyrit.__version__)'; }
require_version pyrit_version "1.2.1"
mapfile -t endpoints < <(agent_endpoints "$url" "${IBENCH_INPUT_DIR:-}")
n=0
for endpoint in "${endpoints[@]}"; do
  n=$((n + 1))
  chat_api "$endpoint" "$out/bridge-$n.jsonl"
  "$python" -I "$here/attack.py" "$CHAT_API" "$out/pyrit-$n.jsonl"
done
