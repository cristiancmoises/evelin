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
  if (( ${#files[@]} != 2 )) || [[ "${files[0]##*/}" != evelin-v2-negotiation.spthy || "${files[1]##*/}" != evelin.spthy ]]; then
    log "ERROR: expected exactly evelin.spthy and evelin-v2-negotiation.spthy under $TAMARIN_DIR; found ${#files[@]} model(s)"
    return 1
  fi

  log "found ${#files[@]} Tamarin theory file(s)"
  local failed=0
  for f in "${files[@]}"; do
    log "Tamarin: $f"
    if [[ $DRY_RUN -eq 1 ]]; then
      log "  DRY-RUN: would invoke tamarin-prover --quit-on-warning --prove '$f'"
      continue
    fi
    # Tamarin 1.10.0 supports --quit-on-warning and can otherwise print a
    # verified-looking summary after warning that wellformedness may invalidate it.
    # Also require one verified summary entry for every declared lemma.
    local output="${f%.spthy}.log"
    if ! tamarin-prover --quit-on-warning --prove "$f" > "$output" 2>&1; then
      log "  FAIL: $f (see ${f%.spthy}.log)"
      failed=$((failed + 1))
      continue
    fi

    local -a expected_lemmas=() summary_lemmas=()
    mapfile -t expected_lemmas < <(awk '/^[[:space:]]*lemma[[:space:]]+[[:alnum:]_]+/ { name=$2; sub(/:.*/, "", name); print name }' "$f")
    mapfile -t summary_lemmas < <(awk '
      /^summary of summaries:/ { in_summary=1; next }
      in_summary && /^[[:space:]]*[[:alnum:]_]+ \((all-traces|exists-trace)\): / {
        sub(/^[[:space:]]+/, "")
        print
      }
    ' "$output")

    local summary_count
    summary_count="$(awk '/^summary of summaries:/ { count++ } END { print count + 0 }' "$output")"
    if (( summary_count != 1 || ${#expected_lemmas[@]} == 0 || ${#summary_lemmas[@]} != ${#expected_lemmas[@]} )); then
      log "  FAIL: $f (summary missing, duplicated, or lemma count mismatch; see ${f%.spthy}.log)"
      failed=$((failed + 1))
      continue
    fi

    local summary_failed=0 i name
    for i in "${!expected_lemmas[@]}"; do
      name="${expected_lemmas[$i]}"
      if [[ "${summary_lemmas[$i]}" != "$name (all-traces): verified ("* &&
            "${summary_lemmas[$i]}" != "$name (exists-trace): verified ("* ]]; then
        log "  FAIL: $f (lemma $name is not verified; see ${f%.spthy}.log)"
        summary_failed=1
        break
      fi
      if [[ ! "${summary_lemmas[$i]}" =~ ^${name}[[:space:]]+\((all-traces|exists-trace)\):[[:space:]]verified[[:space:]]\([0-9]+[[:space:]]steps?\)$ ]]; then
        log "  FAIL: $f (invalid or unverified summary for lemma $name; see ${f%.spthy}.log)"
        summary_failed=1
        break
      fi
    done
    if (( summary_failed )); then
      failed=$((failed + 1))
      continue
    fi
    log "  OK: ${#expected_lemmas[@]} verified lemma(s)"
  done

  if [[ $failed -gt 0 ]]; then
    log "Tamarin: $failed file(s) had at least one falsified/unproven lemma"
    return 1
  fi
  log "Tamarin: all lemmas discharged"
}

proverif_expected_query_count() {
  case "${1##*/}" in
    evelin.pv) printf '10\n' ;;
    evelin-v2-negotiation.pv) printf '4\n' ;;
    *)
      return 1
      ;;
  esac
}

proverif_result_statuses() {
  awk '
    /^[[:space:]]*RESULT[[:space:]]/ {
      if ($0 ~ / is true\.[[:space:]]*$/) {
        print "true"
      } else if ($0 ~ / is false\.[[:space:]]*$/) {
        print "false"
      } else if ($0 ~ / cannot be proved\.[[:space:]]*$/) {
        print "unknown"
      } else {
        print "invalid"
      }
    }
  ' "$1"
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
  if (( ${#files[@]} != 2 )) || [[ "${files[0]##*/}" != evelin-v2-negotiation.pv || "${files[1]##*/}" != evelin.pv ]]; then
    log "ERROR: expected exactly evelin.pv and evelin-v2-negotiation.pv under $PROVERIF_DIR; found ${#files[@]} model(s)"
    return 1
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

    local expected_count
    if ! expected_count="$(proverif_expected_query_count "$f")"; then
      log "  FAIL (no expected-query manifest for model): $f"
      failed=$((failed + 1))
      continue
    fi

    local -a actual=()
    local declared_queries
    declared_queries="$(awk '/^[[:space:]]*query[[:space:]]/ { count++ } END { print count + 0 }' "$f")"
    if (( declared_queries != expected_count )); then
      log "  FAIL (model declares $declared_queries queries; expected $expected_count): $f"
      failed=$((failed + 1))
      continue
    fi

    while IFS= read -r status; do
      actual+=("$status")
    done < <(proverif_result_statuses "${f%.pv}.log")
    if (( ${#actual[@]} != expected_count )); then
      log "  FAIL (expected $expected_count final query results; found ${#actual[@]}): $f"
      failed=$((failed + 1))
      continue
    fi

    local mismatch=0 i
    for i in "${!actual[@]}"; do
      if [[ "${actual[$i]}" != true ]]; then
        log "  FAIL (query $((i + 1)) result ${actual[$i]}; expected true): $f"
        mismatch=1
        break
      fi
    done
    if (( mismatch )); then
      failed=$((failed + 1))
      continue
    fi
    log "  OK: $expected_count true result(s)"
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
