#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/evelin-proverif-runner.XXXXXX")"
trap 'rm -rf -- "$WORK"' EXIT

mkdir -p "$WORK/scripts" "$WORK/verification/proverif" "$WORK/verification/tamarin" "$WORK/bin"
cp "$ROOT/scripts/run-formal-models.sh" "$WORK/scripts/run-formal-models.sh"
cp "$ROOT/verification/tamarin/evelin.spthy" "$WORK/verification/tamarin/evelin.spthy"
cp "$ROOT/verification/tamarin/evelin-v2-negotiation.spthy" "$WORK/verification/tamarin/evelin-v2-negotiation.spthy"
cp "$ROOT/verification/proverif/evelin.pv" "$WORK/verification/proverif/evelin.pv"
cp "$ROOT/verification/proverif/evelin-v2-negotiation.pv" \
  "$WORK/verification/proverif/evelin-v2-negotiation.pv"

cat > "$WORK/bin/proverif" <<'MOCK_PROVERIF'
#!/usr/bin/env bash
set -euo pipefail

case "${PROVERIF_FIXTURE:?}" in
  no-results)
    printf '%s\n' 'FINAL RESULT:'
    exit 0
    ;;
  partial-only)
    printf '%s\n' 'PARTIAL RESULT event(test) is true if auxiliary queries can be proved.'
    exit 0
    ;;
esac

file="${1##*/}"
if [[ "$file" == evelin.pv ]]; then
  count=10
else
  count=4
fi

printf '%s\n' 'FINAL RESULT:'
for ((i=0; i<count; i++)); do
  status=true
  case "$PROVERIF_FIXTURE:$file:$i" in
    reachable-attack:evelin.pv:0|reachable-attack:evelin-v2-negotiation.pv:0) status=false ;;
    mixed-inconclusive:evelin.pv:2) status='cannot be proved' ;;
    missing-result:evelin.pv:9) continue ;;
  esac
  if [[ "$status" == 'cannot be proved' ]]; then
    printf 'RESULT query_%d cannot be proved.\n' "$((i + 1))"
  else
    printf 'RESULT query_%d is %s.\n' "$((i + 1))" "$status"
  fi
done
MOCK_PROVERIF
chmod +x "$WORK/bin/proverif"

cat > "$WORK/bin/tamarin-prover" <<'MOCK_TAMARIN'
#!/usr/bin/env bash
set -euo pipefail
[[ " $* " == *" --quit-on-warning "* ]] || {
  printf '%s\n' 'missing --quit-on-warning' >&2
  exit 2
}
file="${@: -1}"
file="${file##*/}"
if [[ "${TAMARIN_FIXTURE:-verified}" == warning ]]; then
  printf '%s\n' 'WARNING: the following wellformedness checks failed!'
  exit 1
fi
if [[ "$file" == evelin.spthy ]]; then
  names=(current_epoch_origin exec secret_session_key agreement_server agreement_client perfect_forward_secrecy v02_ratchet_forward_secrecy v02_agent_binding v02_filecopy_content_integrity v02_ratchet_exec v02_agent_exec v02_filecopy_exec matched_ratchet_previous_key matched_upload_digest matched_server_ratchet_exec)
  exists=(exec v02_ratchet_exec v02_agent_exec v02_filecopy_exec matched_server_ratchet_exec)
else
  names=(v2_exec v2_caps_agreement v2_server_sees_client_caps v2_key_binds_caps v2_undelivered_finish v2_silent_server)
  exists=(v2_exec v2_undelivered_finish v2_silent_server)
fi
if [[ "${TAMARIN_FIXTURE:-verified}" != no-heading ]]; then
  printf '%s\n' 'summary of summaries:'
fi
for name in "${names[@]}"; do
  quantifier=all-traces
  [[ " ${exists[*]} " == *" $name "* ]] && quantifier=exists-trace
  status=verified
  case "${TAMARIN_FIXTURE:-verified}:$name" in
    falsified-found:secret_session_key) status='falsified - found trace' ;;
    falsified-no-trace:v2_caps_agreement) status='falsified - no trace found' ;;
    incomplete:agreement_server) status='analysis incomplete' ;;
    undetermined:agreement_server) status='analysis undetermined' ;;
    unfinished:agreement_server) status='analysis cannot be finished (reducible operators in subterms)' ;;
    missing:agreement_server) continue ;;
  esac
  printf '  %s (%s): %s (5 steps)\n' "$name" "$quantifier" "$status"
done
MOCK_TAMARIN
chmod +x "$WORK/bin/tamarin-prover"

run_case() {
  local fixture="$1" expected="$2" status=0
  if PATH="$WORK/bin:$PATH" PROVERIF_FIXTURE="$fixture" \
    bash "$WORK/scripts/run-formal-models.sh" proverif \
    >"$WORK/$fixture.log" 2>&1; then
    status=0
  else
    status=$?
  fi

  if [[ "$expected" == pass && "$status" -ne 0 ]]; then
    printf 'FAIL: fixture %s should pass\n' "$fixture" >&2
    return 1
  fi
  if [[ "$expected" == fail && "$status" -eq 0 ]]; then
    printf 'FAIL: fixture %s should fail closed\n' "$fixture" >&2
    return 1
  fi
}

run_case expected-all-true pass
run_case reachable-attack fail
run_case mixed-inconclusive fail
run_case missing-result fail
run_case no-results fail
run_case partial-only fail

if mv "$WORK/verification/proverif/evelin.pv" "$WORK/evelin.pv.hidden"; then
  run_case missing-model fail
  mv "$WORK/evelin.pv.hidden" "$WORK/verification/proverif/evelin.pv"
else
  printf '%s\n' 'FAIL: could not set up missing-model fixture' >&2
  exit 1
fi

run_tamarin_case() {
  local fixture="$1" expected="$2" status=0
  if PATH="$WORK/bin:$PATH" TAMARIN_FIXTURE="$fixture" \
    bash "$WORK/scripts/run-formal-models.sh" tamarin \
    >"$WORK/tamarin-$fixture.log" 2>&1; then
    status=0
  else
    status=$?
  fi
  if [[ "$expected" == pass && "$status" -ne 0 ]]; then
    printf 'FAIL: Tamarin fixture %s should pass\n' "$fixture" >&2
    return 1
  fi
  if [[ "$expected" == fail && "$status" -eq 0 ]]; then
    printf 'FAIL: Tamarin fixture %s should fail closed\n' "$fixture" >&2
    return 1
  fi
}

run_tamarin_case verified pass
run_tamarin_case falsified-found fail
run_tamarin_case falsified-no-trace fail
run_tamarin_case incomplete fail
run_tamarin_case undetermined fail
run_tamarin_case unfinished fail
run_tamarin_case missing fail
run_tamarin_case no-heading fail
run_tamarin_case warning fail

if mv "$WORK/verification/tamarin/evelin-v2-negotiation.spthy" "$WORK/evelin-v2-negotiation.spthy.hidden"; then
  run_tamarin_case missing-required-model fail
  mv "$WORK/evelin-v2-negotiation.spthy.hidden" "$WORK/verification/tamarin/evelin-v2-negotiation.spthy"
else
  printf '%s\n' 'FAIL: could not set up missing required Tamarin model fixture' >&2
  exit 1
fi

if mv "$WORK/verification/tamarin/evelin.spthy" "$WORK/evelin.spthy.hidden"; then
  mv "$WORK/verification/tamarin/evelin-v2-negotiation.spthy" "$WORK/evelin-v2-negotiation.spthy.hidden"
  run_tamarin_case no-required-models fail
  mv "$WORK/evelin.spthy.hidden" "$WORK/verification/tamarin/evelin.spthy"
  mv "$WORK/evelin-v2-negotiation.spthy.hidden" "$WORK/verification/tamarin/evelin-v2-negotiation.spthy"
else
  printf '%s\n' 'FAIL: could not set up empty Tamarin model fixture' >&2
  exit 1
fi

printf '%s\n' 'PASS: ProVerif result and missing-model fixtures rejected as expected; Tamarin warning, summary, partial-model, and zero-model fixtures rejected as expected'
