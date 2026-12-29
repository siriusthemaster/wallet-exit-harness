#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
if [[ -f "$ROOT/.venv/bin/activate" ]]; then
  # shellcheck disable=SC1091
  source "$ROOT/.venv/bin/activate"
fi
export PYTHONPATH="$ROOT/protocol"

mkdir -p "$ROOT/reports"
python3 -m wallet_exit suite --out "$ROOT/reports/suite.json"
python3 -m unittest discover -s "$ROOT/protocol/tests" -v

echo "wallet-exit checks passed"
