#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Mahdi Akil
#
# One command: tests, then the deciding experiment.
#   ./run.sh               default run (200 trials per attack, 2,000 honest reads)
#   ./run.sh --quick       about 30 seconds
#   ./run.sh --trials 1000 --reads 10000      the numbers quoted in the proposal
# Results go to ./results (results.json, summary.txt).
#
# The script looks for Python 3.10 or newer by itself: python3, python3.14 down to
# python3.10, python, py, and the usual Homebrew, python.org and pyenv locations.
# To choose one, run PYTHON=/path/to/python ./run.sh
# If no suitable Python is found and Docker is installed, the same run happens in Docker.
# Set RR_SYSTEM_PYTHON=1 to skip the virtual environment and use the chosen Python as is.
set -euo pipefail
cd "$(dirname "$0")"

ok_python() {
  "$1" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1
}

find_python() {
  local c
  for c in python3 python3.14 python3.13 python3.12 python3.11 python3.10 python py; do
    if command -v "$c" >/dev/null 2>&1 && ok_python "$c"; then
      command -v "$c"
      return 0
    fi
  done
  for c in /opt/homebrew/bin/python3.* /usr/local/bin/python3.* \
           /Library/Frameworks/Python.framework/Versions/3.*/bin/python3 \
           "$HOME"/.pyenv/shims/python3; do
    [[ "$c" == *-config ]] && continue
    if [[ -x "$c" ]] && ok_python "$c"; then
      echo "$c"
      return 0
    fi
  done
  return 1
}

venv_python() {
  if [[ -x .venv/bin/python ]]; then
    echo .venv/bin/python
  elif [[ -x .venv/Scripts/python.exe ]]; then
    echo .venv/Scripts/python.exe
  else
    return 1
  fi
}

setup_venv() {
  local vpy
  vpy="$(venv_python || true)"
  if [[ -z "$vpy" ]] || ! ok_python "$vpy"; then
    echo "== creating .venv"
    "$PY" -m venv --clear .venv || return 1
    vpy="$(venv_python)" || return 1
  fi
  if [[ ! -f .venv/.requirements-installed ]] || ! cmp -s requirements.txt .venv/.requirements-installed; then
    echo "== installing the pinned requirements into .venv"
    "$vpy" -m pip install --quiet --disable-pip-version-check -r requirements.txt || return 1
    cp requirements.txt .venv/.requirements-installed
  fi
  RUN="$vpy"
}

run_in_docker() {
  echo "== running in Docker instead"
  docker build -q -t read-receipts . >/dev/null
  mkdir -p results
  exec docker run --rm -v "$PWD/results:/app/results" read-receipts ${1+"$@"}
}

if [[ -n "${PYTHON:-}" ]]; then
  if ! ok_python "$PYTHON"; then
    echo "PYTHON=$PYTHON is not Python 3.10 or newer." >&2
    exit 2
  fi
  PY="$PYTHON"
elif ! PY="$(find_python)"; then
  echo "No Python 3.10 or newer was found." >&2
  if command -v docker >/dev/null 2>&1; then
    run_in_docker ${1+"$@"}
  fi
  cat >&2 <<'MSG'
Install Python 3.10 or newer (for example from python.org, `brew install python@3.12`
on macOS, or `sudo apt install python3 python3-venv` on Debian and Ubuntu), or install
Docker, and run ./run.sh again. To use a Python that is installed elsewhere:
PYTHON=/path/to/python ./run.sh
MSG
  exit 2
fi
echo "== using $("$PY" -c 'import sys; print(sys.executable, sys.version.split()[0])')"

if [[ "${RR_SYSTEM_PYTHON:-0}" == "1" ]]; then
  RUN="$PY"
elif ! setup_venv; then
  echo "Setting up .venv failed (no network, or the venv module is missing)." >&2
  if "$PY" -c 'import cryptography' >/dev/null 2>&1; then
    echo "== continuing with $PY and the cryptography package it already has" >&2
    RUN="$PY"
  elif command -v docker >/dev/null 2>&1; then
    run_in_docker ${1+"$@"}
  else
    echo "Install the requirements yourself (\"$PY\" -m pip install -r requirements.txt) or install Docker, and run ./run.sh again." >&2
    exit 3
  fi
fi

echo "== unit tests"
PYTHONPATH=src "$RUN" -m unittest discover -s tests -q

echo "== experiment"
PYTHONPATH=src "$RUN" -m readreceipts ${1+"$@"}
