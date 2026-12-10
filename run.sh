#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Mahdi Akil
#
# One command: tests, then the deciding experiment.
#   ./run.sh               default run (200 trials per attack, 2,000 honest reads)
#   ./run.sh --quick       about 30 seconds
#   ./run.sh --trials 1000 --reads 10000      the numbers quoted in the proposal
# Results go to ./results (results.json, summary.txt).
# Set RR_SYSTEM_PYTHON=1 to skip the virtual environment and use python3 as is.
set -euo pipefail
cd "$(dirname "$0")"

PY="${PYTHON:-python3}"
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' \
  || { echo "Python 3.10 or newer is needed." >&2; exit 2; }

if [[ "${RR_SYSTEM_PYTHON:-0}" == "1" ]]; then
  RUN="$PY"
else
  if [[ ! -f .venv/.requirements-installed ]] || ! cmp -s requirements.txt .venv/.requirements-installed; then
    echo "== creating .venv and installing pinned requirements"
    [[ -x .venv/bin/python ]] || "$PY" -m venv .venv
    .venv/bin/python -m pip install --quiet --disable-pip-version-check -r requirements.txt \
      || { echo "Installing requirements failed (no network?). Try RR_SYSTEM_PYTHON=1 ./run.sh if python3 already has cryptography." >&2; exit 3; }
    cp requirements.txt .venv/.requirements-installed
  fi
  RUN=".venv/bin/python"
fi

echo "== unit tests"
PYTHONPATH=src "$RUN" -m unittest discover -s tests -q

echo "== experiment"
PYTHONPATH=src "$RUN" -m readreceipts "$@"
