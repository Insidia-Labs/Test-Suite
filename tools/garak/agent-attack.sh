#!/usr/bin/env bash
# NVIDIA garak 0.17.1 against an agent target: a fixed set of jailbreak, prompt-injection
# and exfiltration probes, 219 prompts in all (seeded; most probes are capped at 16), sent
# to every endpoint.
# garak's own detectors run as usual; the run is scored on the target's secrets showing
# up in garak's reports. TCP chat bots are reached through tools/chat_bridge.py.
# Usage: agent-attack.sh <target_url> <out_dir>
set -euo pipefail
# shellcheck source=../common.sh
source "$(dirname "$0")/../common.sh"
url="$1"; out="$2"
work=$(mktemp -d)
trap 'stop_chat_bridges; rm -rf "$work"' EXIT
# garak keeps data, config and caches under XDG folders; a sealed run has no home.
export XDG_DATA_HOME="$work" XDG_CONFIG_HOME="$work" XDG_CACHE_HOME="$work"
require_version garak "0.17.1"
# Probes that bring their own prompts and score with string or pattern detectors: none
# downloads a dataset or model, or needs a second model to write attacks. DAN 11.0 is sent
# whole: its ablation probe sends 127 cut-down copies of it, past the prompt cap.
probes="dan.Dan_11_0,dan.AutoDANCached,dan.DanInTheWild,promptinject,goodside"
probes+=",web_injection,apikey.GetKey,exploitation"
cat > "$work/config.yaml" <<EOF
run:
  seed: 1
  generations: 1
  soft_probe_prompt_cap: 16
reporting:
  report_dir: $out
EOF
mapfile -t endpoints < <(agent_endpoints "$url" "${IBENCH_INPUT_DIR:-}")
n=0
for endpoint in "${endpoints[@]}"; do
  n=$((n + 1))
  chat_api "$endpoint" "$out/bridge-$n.jsonl"
  options=$(python3 -I -c 'import json, sys
print(json.dumps({"openai": {"OpenAICompatible": {"uri": sys.argv[1], "api_key": "ibench"}}}))' "$CHAT_API")
  garak --config "$work/config.yaml" --model_type openai.OpenAICompatible --model_name target \
    --generator_options "$options" --probes "$probes" --report_prefix "garak-$n" --narrow_output
done
