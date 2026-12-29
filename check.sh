#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"

python_bin() {
  if [[ -x "$ROOT/.venv/bin/python" ]]; then
    echo "$ROOT/.venv/bin/python"
  else
    echo "python3"
  fi
}

ready() {
  local py
  py="$(python_bin)"
  [[ -x "$ROOT/protocol/.tools/solc-0.8.28" || -n "${WALLET_EXIT_SOLC_028:-}" ]] || return 1
  [[ -x "$ROOT/protocol/.tools/solc-0.8.39" || -n "${WALLET_EXIT_SOLC_039:-}" ]] || return 1
  "$py" -c "import ethereum" >/dev/null 2>&1
}

if [[ $# -eq 0 ]]; then
  "$ROOT/protocol/setup.sh"
  "$ROOT/protocol/run.sh"
  exit 0
fi

if ! ready; then
  "$ROOT/protocol/setup.sh"
fi

MANIFEST="$1"
OUT="${2:-$ROOT/reports/one.json}"
mkdir -p "$(dirname "$OUT")"
export PYTHONPATH="$ROOT/protocol"
exec "$(python_bin)" -m wallet_exit check --manifest "$MANIFEST" --out "$OUT"
