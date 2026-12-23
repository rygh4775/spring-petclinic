#!/usr/bin/env bash
# Old name of setup_review_agents.sh, kept until the workflow calls the new one and reads REVIEW_PYTHON.
set -euo pipefail
bash "$(dirname "$0")/setup_review_agents.sh"
echo "PANEL_PYTHON=${RUNNER_TEMP:?}/review-agents-venv/bin/python" >> "$GITHUB_ENV"
