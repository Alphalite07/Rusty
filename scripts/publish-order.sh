#!/usr/bin/env bash
set -euo pipefail

# Topological publish order for the getrusty 0.1.0 package family.
# Default is dry-run. --publish is an explicit opt-in and never runs
# unless the operator also provides CARGO_REGISTRY_TOKEN.
MODE="${1:---dry-run}"

if [[ "$MODE" != "--dry-run" && "$MODE" != "--publish" ]]; then
  echo "usage: scripts/publish-order.sh [--dry-run|--publish]" >&2
  exit 2
fi

if [[ "$MODE" == "--publish" ]]; then
  if [[ -z "${CARGO_REGISTRY_TOKEN:-}" ]]; then
    echo "CARGO_REGISTRY_TOKEN is required for --publish" >&2
    exit 2
  fi
fi

PACKAGES=(
  getrusty-core
  getrusty-perf
  getrusty-sandbox
  getrusty-runtime
  getrusty-interop
  getrusty-ai
  getrusty-ai-cloud
  getrusty-ai-local
  getrusty-cli
  getrusty
)

for package in "${PACKAGES[@]}"; do
  echo "=== $package ==="
  if [[ "$MODE" == "--dry-run" ]]; then
    cargo package --locked --allow-dirty --no-verify -p "$package"
  else
    cargo publish --locked --allow-dirty -p "$package"
  fi
done
