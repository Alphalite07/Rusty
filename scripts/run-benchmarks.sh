#!/usr/bin/env bash
# Record a reproducible criterion benchmark report with hardware
# metadata, per docs/benchmarks/METHODOLOGY.md. The report is
# written to docs/benchmarks/report-<UTC timestamp>.md and also
# echoed to stdout. Review it before committing: a report from a
# noisy/shared machine is not a publishable baseline.
set -euo pipefail

cd "$(dirname "$0")/.."

OUT_DIR="docs/benchmarks"
STAMP="$(date -u +%Y-%m-%dT%H%M%SZ)"
REPORT="${OUT_DIR}/report-${STAMP}.md"

mkdir -p "${OUT_DIR}"

cpu_model() {
  if command -v lscpu >/dev/null 2>&1; then
    lscpu | awk -F: '/Model name/{sub(/^[ \t]+/, "", $2); print $2; exit}'
  elif command -v sysctl >/dev/null 2>&1; then
    sysctl -n machdep.cpu.brand_string 2>/dev/null || echo "unknown"
  else
    echo "unknown"
  fi
}

{
  echo "# Rusty Benchmark Report (${STAMP})"
  echo
  echo "## Environment Metadata"
  echo "- **Git Commit:** \`$(git rev-parse --short HEAD 2>/dev/null || echo 'uncommitted')\`"
  echo "- **Rust Compiler:** \`$(rustc --version)\`"
  echo "- **Cargo:** \`$(cargo --version)\`"
  echo "- **OS / Kernel:** \`$(uname -srm)\`"
  echo "- **CPU:** \`$(cpu_model)\`"
  echo "- **Logical CPUs:** \`$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 'unknown')\`"
  echo
  echo "## Criterion Wall-Clock Results"
  echo '```text'
  cargo bench --locked -p rusty-workspace-suite --bench criterion_suite -- --noplot
  echo '```'
} | tee "${REPORT}"

echo "Recorded reproducible benchmark report at ${REPORT}"
