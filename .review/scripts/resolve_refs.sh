#!/usr/bin/env bash
# Resolves what a pull request job compares, and exports it to later steps:
#   BASE_SHA        tip of the target branch (first parent of the checked-out merge commit)
#   HEAD_SHA        the checked-out merge commit
#   BASE_DIR        a checkout of BASE_SHA, used to tell pre-existing findings from introduced ones
#   REVIEW_DIR      the .review directory holding the pipeline (REVIEW_SCRIPTS is its scripts/)
#   REVIEW_SCRIPTS  the pipeline scripts to run: the base branch's copy, so a pull request
#                   cannot change the checks that judge it. Falls back to the pull request's
#                   copy only when the base branch has none yet.
set -euo pipefail

if ! git rev-parse --verify --quiet HEAD^2 >/dev/null; then
  echo "Expected the pull request merge commit to be checked out" >&2
  exit 1
fi
base_sha="$(git rev-parse HEAD^1)"
head_sha="$(git rev-parse HEAD)"
base_dir="${RUNNER_TEMP:?}/base"

[ -d "$base_dir" ] || git worktree add --detach --force "$base_dir" "$base_sha" >/dev/null

if [ -f "$base_dir/.review/scripts/risk_tier.py" ]; then
  scripts="$base_dir/.review/scripts"
else
  scripts="$PWD/.review/scripts"
  echo "::warning::Base branch has no .review/scripts; using the pull request's copy"
fi

{
  echo "BASE_SHA=$base_sha"
  echo "HEAD_SHA=$head_sha"
  echo "BASE_DIR=$base_dir"
  echo "REVIEW_SCRIPTS=$scripts"
  echo "REVIEW_DIR=$(dirname "$scripts")"
} >> "$GITHUB_ENV"
echo "base=$base_sha head=$head_sha scripts=$scripts"
