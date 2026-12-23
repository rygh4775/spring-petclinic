#!/usr/bin/env bash
# Creates the Python environment for the AI review agents and exports REVIEW_PYTHON to later steps.
# Run after resolve_refs.sh; dependencies are installed from the trusted copy of the pipeline.
set -euo pipefail

python_bin=""
for candidate in python3.13 python3.12 python3.11 python3.10 python3; do
  if command -v "$candidate" >/dev/null && "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 10))'; then
    python_bin="$candidate"
    break
  fi
done
if [ -z "$python_bin" ]; then
  echo "The review agents need Python 3.10 or newer" >&2
  exit 1
fi

venv="${RUNNER_TEMP:?}/review-agents-venv"
"$python_bin" -m venv "$venv"
"$venv/bin/pip" install --quiet --disable-pip-version-check -r "${REVIEW_DIR:?}/review_agents/requirements.txt"
"$venv/bin/python" --version
"$venv/bin/python" "$REVIEW_DIR/review_agents/test_review_agents.py"
echo "REVIEW_PYTHON=$venv/bin/python" >> "$GITHUB_ENV"
