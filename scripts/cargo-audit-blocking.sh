#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
#
# scripts/cargo-audit-blocking.sh
#
# Runs `cargo audit` against the workspace `Cargo.lock` and exits
# non-zero on any *unresolved* advisory. Resolved advisories are
# enumerated below with a justification.
#
# This script is the v1.7 CI blocking gate; v1.6 ran cargo audit
# advisory-only.
#
# Usage:
#   scripts/cargo-audit-blocking.sh            # production mode
#   scripts/cargo-audit-blocking.sh --dry-run  # validate script wiring
#                                              # without invoking cargo-audit
#
# Exit codes:
#   0 — clean
#   1 — unresolved advisory found
#   2 — cargo-audit not installed and not --dry-run
#   3 — Cargo.lock missing

set -euo pipefail

DRY_RUN=0
if [ "${1:-}" = "--dry-run" ]; then
  DRY_RUN=1
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LOCK="$ROOT/Cargo.lock"

if [ ! -f "$LOCK" ]; then
  echo "[cargo-audit-blocking] ERROR: Cargo.lock not found at $LOCK" >&2
  exit 3
fi

# ---- Known-resolved advisories ----
#
# Each line: <RUSTSEC-ID>=<reason>
# Add a line here ONLY after a written justification by the
# security team. Each ignore expires when the dependency is
# updated; the CI runs without these by default and fails noisily
# if a real exposure ever surfaces.
#
# Format: each line is a `--ignore RUSTSEC-XXXX-YYYY` flag.

IGNORES=(
  # Example (none active for v1.7.0):
  # "RUSTSEC-2024-0000"  # transitive in dev-deps only; unreachable
)

ignore_args=()
for adv in "${IGNORES[@]}"; do
  ignore_args+=( "--ignore" "$adv" )
done

if [ "$DRY_RUN" -eq 1 ]; then
  echo "[cargo-audit-blocking] DRY-RUN: would invoke 'cargo audit ${ignore_args[*]}'"
  echo "[cargo-audit-blocking] DRY-RUN: ignored advisories: ${IGNORES[*]:-<none>}"
  echo "[cargo-audit-blocking] DRY-RUN: Cargo.lock: $LOCK"
  echo "[cargo-audit-blocking] DRY-RUN: exiting 0"
  exit 0
fi

if ! command -v cargo-audit >/dev/null 2>&1; then
  if ! cargo audit --version >/dev/null 2>&1; then
    echo "[cargo-audit-blocking] ERROR: cargo-audit not installed" >&2
    echo "  install via: cargo install cargo-audit --locked" >&2
    exit 2
  fi
fi

cd "$ROOT"

echo "[cargo-audit-blocking] running cargo audit ..."

# Capture advisory output for parsing.
AUDIT_OUT="$(mktemp)"
trap 'rm -f "$AUDIT_OUT"' EXIT

if cargo audit "${ignore_args[@]}" --json > "$AUDIT_OUT" 2>&1; then
  echo "[cargo-audit-blocking] PASS — no unresolved advisories"
  exit 0
fi

# Non-zero exit from cargo audit. Distinguish "advisories found"
# from "tool failed to run".

if grep -q 'vulnerabilities' "$AUDIT_OUT"; then
  echo "[cargo-audit-blocking] FAIL — unresolved advisory(ies):" >&2
  cat "$AUDIT_OUT" >&2
  exit 1
fi

echo "[cargo-audit-blocking] ERROR — cargo-audit tool failure:" >&2
cat "$AUDIT_OUT" >&2
exit 2
