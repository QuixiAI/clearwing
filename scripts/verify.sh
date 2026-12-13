#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [[ -d ".venv/bin" ]]; then
    export PATH="$REPO_ROOT/.venv/bin:$PATH"
fi

echo "==> [1/4] Ruff lint check"
ruff check clearwing/ tests/

echo "==> [2/4] Knowledge pack integrity check"
python scripts/build_knowledge_pack.py --check

echo "==> [3/4] Scoped mypy type check"
mypy --follow-imports=silent \
    clearwing/findings \
    clearwing/sourcehunt \
    clearwing/capabilities.py \
    clearwing/agent/tools \
    clearwing/core \
    clearwing/reporting/quality.py

echo "==> [4/4] Unit test suite (excluding integration)"
pytest -q -m "not integration"

echo "==> All CI parity checks passed."
