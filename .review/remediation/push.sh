#!/usr/bin/env bash
# Commit a checked patch on top of the pull request branch and push it through the
# CodeConnections GitHub App connection, using the runner's role. No code of the change runs here.
#
# usage: push.sh <owner/name> <branch> <expected head sha> <patch> <commit message file> <checked tree>
# The commit must have exactly the tree the patch check judged. Prints the new commit id.
# Exit code 3: the branch moved while the agent was working. Exit code 4: unexpected tree.
set -euo pipefail

repository="$1" branch="$2" expected="$3" patch="$(realpath "$4")" message="$(realpath "$5")" checked="$6"
here="$(cd "$(dirname "$0")" && pwd)"

[[ "$repository" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || { echo "Unexpected repository name" >&2; exit 2; }
[[ "$branch" =~ ^[A-Za-z0-9_][A-Za-z0-9_./-]*$ ]] || { echo "Unexpected branch name" >&2; exit 2; }

read -r arn agent < <(python3 - "$here/remediation.json" <<'PY'
import json, sys
config = json.load(open(sys.argv[1], encoding="utf-8"))
print(config["connection_arn"], config["agent"])
PY
)
IFS=: read -r _ _ _ region account resource <<< "$arn"
url="https://codeconnections.$region.amazonaws.com/git-http/$account/$region/${resource#connection/}/$repository.git"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# A private HOME keeps the credential helper out of the runner's own git configuration.
export HOME="$work/home"
mkdir -p "$HOME"
git config --global credential.helper '!aws codecommit credential-helper $@'
git config --global credential.UseHttpPath true

git clone -q --depth 1 --single-branch --branch "$branch" "$url" "$work/repo"
cd "$work/repo"
if [ "$(git rev-parse HEAD)" != "$expected" ]; then
  echo "The branch moved to $(git rev-parse --short HEAD) while the agent was working" >&2
  exit 3
fi
git apply --index --whitespace=nowarn "$patch"
if [ "$(git write-tree)" != "$checked" ]; then
  echo "Applying the patch did not produce the tree that was checked" >&2
  exit 4
fi
git -c user.name="$agent" -c user.email="$agent@users.noreply.github.com" commit -q -F "$message"
# The lease makes the push conditional on the branch still being at the commit the agent
# worked on, so a branch that was rolled back or deleted meanwhile is not overwritten.
git push -q --force-with-lease="refs/heads/$branch:$expected" origin "HEAD:refs/heads/$branch"
git rev-parse HEAD
