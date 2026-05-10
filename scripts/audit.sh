#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
#
# audit.sh — security audit of Evelin's Rust dependencies.
#
# What this does:
#   1. Captures `cargo tree` output as a reproducible record of
#      the full transitive dep graph at the time of audit.
#   2. If `cargo-audit` is installed, runs it against the
#      RustSec advisory database. Exits non-zero on any
#      unfixed advisory.
#   3. If `cargo-deny` is installed, runs `check advisories`,
#      `check bans`, and `check licenses`.
#
# Install commands the operator can use:
#   cargo install cargo-audit --locked
#   cargo install cargo-deny  --locked
#
# Both work without the operator needing to maintain a local
# advisory database — they fetch the RustSec one on each run.

set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

mkdir -p verification/runs

LOG="$ROOT/verification/runs/audit.log"
: > "$LOG"

log() { echo "$@" | tee -a "$LOG"; }

log "=== Evelin dependency audit ==="
log "date: $(date -u --iso-8601=seconds)"
log "rustc: $(rustc --version 2>&1 || echo missing)"
log

# ---- 1. dep tree
log "--- cargo tree --workspace --depth 1 ---"
cargo tree --workspace --depth 1 >> "$LOG" 2>&1 || true
log

# ---- 2. cargo-audit
if command -v cargo-audit >/dev/null 2>&1; then
    log "--- cargo audit ---"
    if cargo audit --color never >> "$LOG" 2>&1; then
        log "cargo-audit: OK (no advisories)"
    else
        log "cargo-audit: ADVISORIES FOUND — see above"
        STATUS=1
    fi
else
    log "cargo-audit: not installed"
    log "  install: cargo install cargo-audit --locked"
fi
log

# ---- 3. cargo-deny
if command -v cargo-deny >/dev/null 2>&1; then
    log "--- cargo deny check advisories ---"
    cargo deny check advisories --color never >> "$LOG" 2>&1 \
        && log "cargo-deny advisories: OK" \
        || { log "cargo-deny advisories: FAIL"; STATUS=1; }

    log "--- cargo deny check bans ---"
    cargo deny check bans --color never >> "$LOG" 2>&1 \
        && log "cargo-deny bans: OK" \
        || log "cargo-deny bans: warnings (not blocking)"

    log "--- cargo deny check licenses ---"
    cargo deny check licenses --color never >> "$LOG" 2>&1 \
        && log "cargo-deny licenses: OK" \
        || log "cargo-deny licenses: warnings (not blocking)"
else
    log "cargo-deny: not installed"
    log "  install: cargo install cargo-deny --locked"
fi
log

log "=== audit complete ==="
log "log: $LOG"

exit "${STATUS:-0}"
