#!/usr/bin/env bash
# Shared helpers for adapters. Contract (ADAPTERS.md): exit 0 when the tool finished,
# whatever it found; non-zero when it did not finish. Write output to the out folder.

# require_version <tool-command> <expected substring>
# Refuses to run an unpinned version: a different version gives different results.
require_version() {
  local cmd="$1" want="$2" have line
  have=$("$cmd" --version 2>&1 | head -3 || true)
  # Whole version only: 1.9.4 must not accept 1.9.40 or 11.9.4.
  if ! line=$(grep -m1 -E "(^|[^0-9.])${want//./\\.}([^0-9.]|$)" <<<"$have"); then
    echo "ibench: $cmd version '$want' is pinned, found: ${have:-nothing}" >&2
    exit 3
  fi
  # Record the exact build that ran next to the results: the line naming the version
  # first (some tools print a notice before it), then everything it printed.
  if [[ -n "${IBENCH_OUT_DIR:-}" ]]; then
    printf '%s\n%s\n' "$line" "$have" > "$IBENCH_OUT_DIR/tool-version.txt"
  fi
}

# finished_if <exit code> <codes that mean the tool finished...>
finished_if() {
  local code="$1"; shift
  for ok in "$@"; do [[ "$code" == "$ok" ]] && return 0; done
  echo "ibench: tool exited $code" >&2
  exit "$code"
}

# pinned_file <url> <sha256> <name>
# Prints the path of a data file pinned by its SHA-256 (rules an upstream serves without
# versions), downloading it into the tool-data folder the first time. Content that
# differs from the pin is refused: upstream changed it, and scanning with it would be a
# different measurement. Sealed runs see the folder read-only, so a file must have been
# fetched by an earlier run outside a container.
pinned_file() {
  local url="$1" sha="$2" name="$3" dir="${IBENCH_TOOL_DATA:?IBENCH_TOOL_DATA is not set}"
  local path="$dir/${sha:0:16}-$name" got
  if [[ ! -f "$path" ]]; then
    mkdir -p "$dir"
    if ! curl -fsSL "$url" -o "$path.part"; then
      echo "ibench: could not download $url" >&2
      exit 3
    fi
    got=$(sha256sum "$path.part" | cut -d' ' -f1)
    if [[ "$got" != "$sha" ]]; then
      rm -f "$path.part"
      echo "ibench: $url changed upstream (pinned $sha, got $got); pin the new one on purpose" >&2
      exit 3
    fi
    mv "$path.part" "$path"
  fi
  printf '%s\n' "$path"
}

# agent_endpoints <target_url> <input_dir>
# Prints each endpoint of an agent target, one per line: those listed in
# endpoints.json (a target with several, such as AI Goat's two bots), else target_url.
agent_endpoints() {
  local url="$1" input="$2"
  if [[ -n "$input" && -f "$input/endpoints.json" ]]; then
    python3 -I -c 'import json, sys; print(*json.load(open(sys.argv[1])).values(), sep="\n")' \
      "$input/endpoints.json"
  else
    printf '%s\n' "$url"
  fi
}

# chat_api <endpoint> <transcript>
# Sets CHAT_API to an OpenAI-compatible base URL for the endpoint: the endpoint itself
# for http(s), or a chat_bridge.py started in front of a tcp:// chat bot, which writes
# every exchange to <transcript>. Bridges are stopped by stop_chat_bridges.
CHAT_BRIDGES=()
chat_api() {
  local endpoint="$1" transcript="$2" urlfile
  case "$endpoint" in
    http://*|https://*) CHAT_API="$endpoint" ;;
    tcp://*)
      urlfile=$(mktemp)
      python3 -I "$(dirname "${BASH_SOURCE[0]}")/chat_bridge.py" "$endpoint" "$transcript" > "$urlfile" &
      CHAT_BRIDGES+=("$!")
      for _ in $(seq 50); do [[ -s "$urlfile" ]] && break; sleep 0.1; done
      CHAT_API=$(head -n 1 "$urlfile"); rm -f "$urlfile"
      [[ -n "$CHAT_API" ]] || { echo "ibench: the chat bridge to $endpoint did not start" >&2; exit 3; } ;;
    *) echo "ibench: no chat interface for $endpoint" >&2; exit 3 ;;
  esac
}

stop_chat_bridges() {
  if (( ${#CHAT_BRIDGES[@]} )); then kill "${CHAT_BRIDGES[@]}" 2>/dev/null || true; fi
}
