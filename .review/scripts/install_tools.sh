#!/usr/bin/env bash
# Installs the pinned scanners used by the deterministic gates into $1 (default: ~/.local/bin).
# Release archives are verified against the checksum file published with each release.
set -euo pipefail

GITLEAKS_VERSION="${GITLEAKS_VERSION:-8.30.1}"
TRIVY_VERSION="${TRIVY_VERSION:-0.77.0}"
SEMGREP_VERSION="${SEMGREP_VERSION:-1.189.0}"

bin_dir="${1:-$HOME/.local/bin}"
mkdir -p "$bin_dir"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

case "$(uname -m)" in
  aarch64 | arm64) gitleaks_arch="arm64"; trivy_arch="ARM64" ;;
  x86_64) gitleaks_arch="x64"; trivy_arch="64bit" ;;
  *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

# fetch_verified <release base URL> <archive name> <checksums file name> <binary name>
fetch_verified() {
  local base_url="$1" archive="$2" checksums="$3" binary="$4" dir
  dir="$work/$binary"
  mkdir -p "$dir"
  curl -fsSL --retry 3 -o "$dir/$archive" "$base_url/$archive"
  curl -fsSL --retry 3 -o "$dir/$checksums" "$base_url/$checksums"
  (cd "$dir" && grep " $archive\$" "$checksums" | sha256sum -c -)
  tar -xzf "$dir/$archive" -C "$dir" "$binary"
  install -m 0755 "$dir/$binary" "$bin_dir/$binary"
}

fetch_verified "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}" \
  "gitleaks_${GITLEAKS_VERSION}_linux_${gitleaks_arch}.tar.gz" "gitleaks_${GITLEAKS_VERSION}_checksums.txt" gitleaks

fetch_verified "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}" \
  "trivy_${TRIVY_VERSION}_Linux-${trivy_arch}.tar.gz" "trivy_${TRIVY_VERSION}_checksums.txt" trivy

# Semgrep needs a newer Python than some build images ship, so it runs from its official image.
docker pull --quiet "semgrep/semgrep:${SEMGREP_VERSION}"

"$bin_dir/gitleaks" version
"$bin_dir/trivy" --version | sed -n 1p
docker run --rm "semgrep/semgrep:${SEMGREP_VERSION}" semgrep --version
