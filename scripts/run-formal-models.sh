#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
#
# run-formal-models.sh — drive Tamarin and ProVerif over every model
# in verification/. Used both by .forgejo/workflows/formal-models.yaml
# and by operators running `make verify` locally.
#
# Usage:
#   scripts/run-formal-models.sh [tamarin|proverif|all]
#   scripts/run-formal-models.sh --dry-run
#
# Modes:
#   tamarin    — run all *.spthy with --prove
#   proverif   — run all *.pv
#   all        — both, sequentially
#   --dry-run  — find files, validate scripts, but skip invocation
#                (used in dev environments without the prover binaries)
#
# Exit codes:
#   0  — every lemma/query verified
#   1  — at least one lemma/query failed
#   2  — prover binary missing or environment error

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TAMARIN_DIR="${ROOT}/verification/tamarin"
PROVERIF_DIR="${ROOT}/verification/proverif"

DRY_RUN=0
MODE="all"

for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    tamarin|proverif|all) MODE="$arg" ;;
    -h|--help)
      grep '^# ' "$0" | sed 's/^# \?//'
      exit 0 ;;
    *)
      echo "unknown arg: $arg" >&2
      exit 2 ;;
  esac
done

log() { printf '[run-formal-models] %s\n' "$*"; }

run_tamarin() {
  if ! command -v tamarin-prover >/dev/null 2>&1; then
    if [[ $DRY_RUN -eq 1 ]]; then
      log "DRY-RUN: tamarin-prover not installed; skipping (would invoke on real run)"
      return 0
    fi
    log "ERROR: tamarin-prover binary not found in PATH"
    return 2
  fi

  local files
  mapfile -t files < <(find "$TAMARIN_DIR" -maxdepth 1 -name '*.spthy' | sort)
  if [[ ${#files[@]} -eq 0 ]]; then
    log "no .spthy files found under $TAMARIN_DIR"
    return 0
  fi

  log "found ${#files[@]} Tamarin theory file(s)"
  local failed=0
  for f in "${files[@]}"; do
    log "Tamarin: $f"
    if [[ $DRY_RUN -eq 1 ]]; then
      log "  DRY-RUN: would invoke tamarin-prover --prove '$f'"
      continue
    fi
    # --prove discharges every lemma. Tamarin prints "verified" /
    # "falsified" per lemma; non-zero exit on any falsified.
    if ! tamarin-prover --prove "$f" > "${f%.spthy}.log" 2>&1; then
      log "  FAIL: $f (see ${f%.spthy}.log)"
      failed=$((failed + 1))
    else
      log "  OK"
    fi
  done

  if [[ $failed -gt 0 ]]; then
    log "Tamarin: $failed file(s) had at least one falsified/unproven lemma"
    return 1
  fi
  log "Tamarin: all lemmas discharged"
}

run_proverif() {
  if ! command -v proverif >/dev/null 2>&1; then
    if [[ $DRY_RUN -eq 1 ]]; then
      log "DRY-RUN: proverif not installed; skipping (would invoke on real run)"
      return 0
    fi
    log "ERROR: proverif binary not found in PATH"
    return 2
  fi

  local files
  mapfile -t files < <(find "$PROVERIF_DIR" -maxdepth 1 -name '*.pv' | sort)
  if [[ ${#files[@]} -eq 0 ]]; then
    log "no .pv files found under $PROVERIF_DIR"
    return 0
  fi

  log "found ${#files[@]} ProVerif file(s)"
  local failed=0
  for f in "${files[@]}"; do
    log "ProVerif: $f"
    if [[ $DRY_RUN -eq 1 ]]; then
      log "  DRY-RUN: would invoke proverif '$f'"
      continue
    fi
    # ProVerif outputs "RESULT ... is true" / "is false" per query.
    # We grep for "is false" in addition to checking exit code.
    if ! proverif "$f" > "${f%.pv}.log" 2>&1; then
      log "  FAIL (non-zero exit): $f"
      failed=$((failed + 1))
      continue
    fi
    if grep -q 'RESULT.*is false' "${f%.pv}.log"; then
      log "  FAIL (query falsified): $f"
      failed=$((failed + 1))
      continue
    fi
    log "  OK"
  done

  if [[ $failed -gt 0 ]]; then
    log "ProVerif: $failed file(s) had at least one false/unproven query"
    return 1
  fi
  log "ProVerif: all queries discharged"
}

main() {
  log "starting (mode=${MODE}, dry_run=${DRY_RUN})"
  log "tamarin dir:  $TAMARIN_DIR"
  log "proverif dir: $PROVERIF_DIR"

  case "$MODE" in
    tamarin)  run_tamarin ;;
    proverif) run_proverif ;;
    all)
      run_tamarin && run_proverif
      ;;
  esac
}

main
