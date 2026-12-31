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
WORKTREE_STATE="$(if git diff-index --quiet HEAD --; then echo clean; else echo dirty; fi)"

mkdir -p "${OUT_DIR}"

cpu_model() {
  if command -v lscpu >/dev/null 2>&1; then
    lscpu | awk -F: '/Model name/{sub(/^[ \t]+/, "", $2); print $2; exit}'
  elif command -v sysctl >/dev/null 2>&1; then
    sysctl -n machdep.cpu.brand_string 2>/dev/null || echo "unknown"
  elif command -v powershell.exe >/dev/null 2>&1; then
    powershell.exe -NoProfile -Command \
      "(Get-CimInstance Win32_Processor | Select-Object -First 1 -ExpandProperty Name)" |
      tr -d '\r'
  else
    echo "unknown"
  fi
}

os_metadata() {
  if command -v powershell.exe >/dev/null 2>&1; then
    powershell.exe -NoProfile -Command \
      '(Get-CimInstance Win32_OperatingSystem).Caption + " build " + (Get-CimInstance Win32_OperatingSystem).BuildNumber' |
      tr -d '\r'
  else
    uname -srm
  fi
}

memory_bytes() {
  if command -v powershell.exe >/dev/null 2>&1; then
    powershell.exe -NoProfile -Command \
      "(Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory" |
      tr -d '\r'
  elif command -v sysctl >/dev/null 2>&1; then
    sysctl -n hw.memsize 2>/dev/null || echo "unknown"
  elif command -v free >/dev/null 2>&1; then
    free -b | awk '/^Mem:/{print $2}'
  else
    echo "unknown"
  fi
}

logical_cpus() {
  if command -v getconf >/dev/null 2>&1; then
    getconf _NPROCESSORS_ONLN 2>/dev/null || echo "unknown"
  elif command -v powershell.exe >/dev/null 2>&1; then
    powershell.exe -NoProfile -Command \
      "(Get-CimInstance Win32_ComputerSystem).NumberOfLogicalProcessors" |
      tr -d '\r'
  else
    echo "unknown"
  fi
}

{
  echo "# Rusty Benchmark Report (${STAMP})"
  echo
  echo "> Smoke run only, not a performance baseline. Repeat on quiet, named hardware before using these figures for release or regression claims."
  echo
  echo "## Environment Metadata"
  echo "- **Git Commit:** \`$(git rev-parse --short HEAD 2>/dev/null || echo 'uncommitted')\`"
  echo "- **Working Tree:** \`${WORKTREE_STATE}\`"
  echo "- **Rust Compiler:** \`$(rustc --version)\`"
  echo "- **Cargo:** \`$(cargo --version)\`"
  echo "- **Target Triple:** \`$(rustc -vV | sed -n 's/^host: //p')\`"
  echo "- **OS / Kernel / Build:** \`$(os_metadata)\`"
  echo "- **CPU:** \`$(cpu_model)\`"
  echo "- **Logical CPUs:** \`$(logical_cpus)\`"
  echo "- **Installed RAM (bytes):** \`$(memory_bytes)\`"
  echo "- **Build Profile:** \`release\` (via \`cargo bench\`)"
  echo
  echo "## Criterion Wall-Clock Results"
  echo '```text'
  cargo bench --locked -p getrusty-workspace-suite --bench criterion_suite -- --noplot
  echo '```'
  echo
  echo "## Gungraun Wall-Clock Results"
  echo '```text'
  if [[ "$(uname -s)" == "Linux" ]] && command -v valgrind >/dev/null 2>&1; then
    cargo bench --locked -p getrusty-workspace-suite --bench gungraun_suite
  else
    echo "Not run: Gungraun requires Linux and Valgrind; this host is $(uname -s)."
  fi
  echo '```'
} | tee "${REPORT}"

echo "Recorded reproducible benchmark report at ${REPORT}"
