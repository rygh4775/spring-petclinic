#!/usr/bin/env bash
# Installs the pinned Open Policy Agent binary into $1 (default: ~/.local/bin), verified against
# the checksum published with the release, then runs the policy's own tests.
set -euo pipefail

OPA_VERSION="${OPA_VERSION:-1.23.2}"
bin_dir="${1:-$HOME/.local/bin}"
policy_dir="${2:-}"
mkdir -p "$bin_dir"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

case "$(uname -m)" in
  aarch64 | arm64) asset="opa_linux_arm64_static" ;;
  x86_64) asset="opa_linux_amd64_static" ;;
  *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

base_url="https://github.com/open-policy-agent/opa/releases/download/v${OPA_VERSION}"
curl -fsSL --retry 3 --max-time 120 -o "$work/$asset" "$base_url/$asset"
curl -fsSL --retry 3 --max-time 60 -o "$work/$asset.sha256" "$base_url/$asset.sha256"
(cd "$work" && sha256sum -c "$asset.sha256")
install -m 0755 "$work/$asset" "$bin_dir/opa"
"$bin_dir/opa" version | sed -n 1p

if [ -n "$policy_dir" ]; then
  "$bin_dir/opa" check --strict "$policy_dir"
  "$bin_dir/opa" test "$policy_dir"
fi
